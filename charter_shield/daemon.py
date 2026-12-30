"""常駐程式：收集事件 → 偵測 → 閘門。單一執行緒處理，CLI 透過 root 專用 socket 下指令。"""
import grp, json, os, queue, signal, socket, stat, struct, sys, threading, time
from . import VERSION, attrib, collect, config, hardware, hooks, integrity, jitter, perfmon, priv_helper, proxy
from .auditlog import AuditLog, LogError
from .detect import Detection, Detector, _norm_path
from .util import cap, clean_str, read_private, write_all
from .firewall import Egress, Nft, NullFirewall
from collections import defaultdict
from .gate import Gate, Host, Refused, proc_start, proc_comm


class Paths:
    def __init__(self, base=""):
        self.conf = base + "/etc/charter-shield/config.json"
        self.pin = base + "/etc/charter-shield/constitution.sha256"
        self.state = base + "/var/lib/charter-shield"
        self.run = base + "/run/charter-shield"
        self.ctl = self.run + "/ctl.sock"
        self.hook = self.run + "/hook.sock"


def g_learned(d):
    return {u: sorted(v) for u, v in d.learned.items()}


def _listen(path, mode, gid=0):
    if os.path.lexists(path):
        os.unlink(path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        s.bind(path)
    finally:
        os.umask(old)
    os.chown(path, 0, gid); os.chmod(path, mode)
    s.listen(64)
    return s


def _readline(c, limit=16384):
    end = time.monotonic() + 3          # 整體期限，防止一次送一個位元組拖住
    buf = b""
    while b"\n" not in buf and len(buf) < limit:
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError("slow client")
        c.settimeout(left)
        d = c.recv(4096)
        if not d:
            break
        buf += d
    return buf.split(b"\n")[0].decode("utf-8", "replace")


class Daemon:
    def __init__(self, paths):
        self.paths = paths
        self.cfg = config.load(paths.conf)
        self.log = AuditLog(paths.state, rotate_bytes=self.cfg["audit"]["rotate_bytes"], keep_files=self.cfg["audit"]["keep_files"])
        errs = integrity.check(pin=paths.pin)
        self.integrity = errs
        mode = "monitor" if errs else self.cfg["mode"]
        det_cfg, self.jitter_hash = jitter.apply_jitter(self.cfg, paths.state)
        self.det = Detector(det_cfg)
        host = Host()
        self.uids = {host.uid(u): u for u in self.cfg["host"]["web_accounts"] if host.uid(u)}
        src = self.cfg["sources"]
        self.nft = Nft(self.cfg)
        observe = list(self.uids) if src["host_monitor"] and self.cfg["rules"]["web_outbound"]["enabled"] else []
        self.observe = bool(observe)
        if errs:
            self.observe = False      # 雜湊不符時完全不碰防火牆，既有規則原樣保留
        else:
            self.nft.setup(observe, enforce=(mode == "enforce"))
        self.proxy = proxy.TrustedProxyResolver(self.cfg["proxy"])
        cf_cfg = self.cfg["proxy"]["cloudflare"]
        self.cf_api = proxy.CloudflareAPI(cf_cfg) if (self.proxy.enabled and self.proxy.cf_enabled and cf_cfg.get("api_enabled")) else None
        self.proxy_warned = {}
        self.next_cf_refresh = 0.0
        self.gate = Gate(self.cfg, self.log, self.nft if mode == "enforce" else NullFirewall(), host, mode=mode,
                         egress=Egress(self.cfg) if mode == "enforce" else None, proxy=self.proxy, cf_api=self.cf_api)
        self.mem = os.path.join(paths.state, "memory.json")
        self.learned, self.learned_dirty = {}, False
        self.restore()
        dec = self.cfg["deception"]
        self.det.honey = {u for u in self.det.honey if host.uid(u) is None}   # 真實存在的帳號絕不當誘餌
        if dec["enabled"] and dec["bait_path"]:
            bp = os.path.join(paths.state, "bait.json")
            try:
                b = json.loads(read_private(bp))
                if not (isinstance(b, dict) and isinstance(b.get("user"), str) and isinstance(b.get("token"), str) and len(b["token"]) >= 16):
                    raise ValueError
            except (FileNotFoundError, ValueError):
                b = hooks.new_bait(); self._save(bp, b)
            self.det.bait = b
        self.recent_files = []
        self.facts = {}
        self.lin = self.writer = None
        self.warned = {}
        self.cbkey = self._key("callback.key")
        self._key("pwfp.key")
        self.pam_seen = {}
        self.gate.on_forget = self.det.forget
        self.q = queue.Queue(maxsize=200000)
        self.counts, self.active, self.started = {}, [], time.time()
        self.tails = []
        self.journal = self.procs = self.files = None
        if src["ssh"] == "journald":
            self.journal = collect.Journal(self.q); self.active.append("sshd:journald")
        elif src["ssh"] == "file":
            self.tails.append(("ssh", collect.Tail(src["auth_log"]))); self.active.append("sshd:" + src["auth_log"])
        for f in src["web_logs"]:
            self.tails.append(("web", collect.Tail(f)))
            if os.path.exists(f):
                self.active.append("web:" + f)
        for f in src["login_hook_files"]:
            self.tails.append(("hook", collect.Tail(f))); self.active.append("hook:" + f)
        if src["packet_capture"]:
            collect.SynCapture(self.q, src["capture_interfaces"]); self.active.append("syn-capture")
        if src["host_monitor"]:
            self.procs = collect.ProcWatch(self.q, lambda i: True)
            if self.cfg["lights"]["attribution"]:
                self.lin = self.procs.lineage = attrib.Lineage()
                self.writer = attrib.Writer(self.cfg["host"]["web_roots"], self.cfg["rules"]["webshell_file"]["extensions"], self.lin)
                self.active.append("attrib:" + ("fanotify" if self.writer.live else "lineage-only"))
            self.active.append("proc:" + ("netlink" if self.procs.live else "poll"))
            self.files = collect.FileWatch(self.cfg["host"]["web_roots"], self.cfg["rules"]["webshell_file"]["extensions"])
            self.active.append("files")
            if self.observe:
                self.active.append("outbound:nft")
        self.hw = None
        hc = self.cfg["hardware"]
        if hc["enabled"]:
            self.hwq = queue.Queue(maxsize=10000)
            self.hw_watch = hardware.Watch(self.hwq, tuple(hc["boot_paths"]))
            self.hw_boot = hardware.boot_snapshot(tuple(hc["boot_paths"]))
            self.hw_msr = hardware.msr_loaded()
            self.hw_spike = hardware.Spike(hc["edac_window_seconds"], hc["edac_spike_threshold"])
            self.hw_edac = hardware.edac()[0]
            self.hw_recent = {}
            self.hw_exec = None
            self.hw_fds = set()
            self.hw_fd_next = 0
            self.hw_next = 0
            if self.lin is None:
                self.lin = attrib.Lineage()
            self.hw = True
            self.active.append("hardware:" + ("fanotify" if self.hw_watch.live else "poll-only"))
            self.log.write("hardware_baseline", msr_loaded=self.hw_msr, edac=self.hw_edac,
                           boot_files=sorted(k for k, v in self.hw_boot.items() if v is not None))
        self.pm = None
        pc = hc.get("perfmon", {})
        if pc.get("enabled"):
            ok, why = perfmon.pmu_available()
            if ok:
                self.pm = {"counters": {}, "next": 0.0, "last": None,
                           "tracker": perfmon.SuspectTracker(pc["min_misses_per_sec"], pc["min_miss_ratio"], int(pc["samples"]))}
                self.active.append("perfmon")
                self.log.write("hardware_baseline", what="perfmon_started", interval_seconds=pc["interval_seconds"],
                               reason="可疑程序監看已啟用：只記錄，不自動處置")
            else:
                self.active.append("perfmon:unavailable")
                self.log.write("hardware_warn", what="perfmon_unavailable", level="warn",
                               reason="可疑程序監看：無法偵測（" + why + "）")
        os.makedirs(paths.run, exist_ok=True)
        st = os.lstat(paths.run)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            raise PermissionError(f"{paths.run} 必須是屬於 root 的目錄")
        os.chmod(paths.run, 0o755)
        self._serve(_listen(paths.ctl, 0o600), self._ctl_conn)
        if src["login_hook_group"]:
            self._serve(_listen(paths.hook, 0o660, grp.getgrnam(src["login_hook_group"]).gr_gid), self._hook_conn)
        else:
            self._serve(_listen(paths.hook, 0o600), self._hook_conn)     # PAM 掛勾以 root 連線
        self.active.append("hook:socket")
        hc_h = self.cfg["hooks"]
        if hc_h.get("http_unix_socket"):
            hooks.serve_unix(hc_h["http_unix_socket"], self._ask, dec["tarpit_max_concurrent"],
                             group=hc_h.get("http_group", ""), allowed_uids=hc_h.get("allowed_uids", ()))
            self.active.append("http_unix:" + hc_h["http_unix_socket"])
        if hc_h["http_listen"]:
            hooks.serve(hc_h["http_listen"], self._ask, dec["tarpit_max_concurrent"])
            self.active.append("http:" + hc_h["http_listen"])
        self.log.write("started", version=VERSION, mode=mode, sources=self.active, integrity_errors=errs,
                       jitter_enabled=bool(self.cfg["jitter"]["enabled"]), jitter_hash=self.jitter_hash,
                       constitution=integrity.sha(config.ROOT / "CONSTITUTION.md") if (config.ROOT / "CONSTITUTION.md").exists() else "",
                       config=integrity.sha(paths.conf))

    def restore(self):
        """讀回輔助狀態。壞掉的部分捨棄並提示，不讓常駐程式起不來。"""
        try:
            m = json.loads(read_private(self.mem, 256 << 20))
            if not isinstance(m, dict):
                raise ValueError("not an object")
        except FileNotFoundError:
            return
        except (ValueError, RecursionError) as e:
            print(f"memory.json 無法讀取，已略過：{e}", file=sys.stderr); return
        pick = lambda k, ok: {a: v for a, v in m[k].items() if ok(v)} if isinstance(m.get(k), dict) else {}
        now = time.time()
        self.gate.known = pick("known", lambda v: isinstance(v, list))
        self.gate.guard_last = pick("guard_used", lambda v: isinstance(v, int))
        self.gate.devices = pick("devices", lambda v: isinstance(v, str))
        self.gate.policy.load(m.get("policy", {}))
        self.learned = pick("learned", lambda v: isinstance(v, dict))
        self.det.ultra = defaultdict(list, pick("ultra", lambda v: isinstance(v, list) and all(isinstance(t, (int, float)) and t <= now + 60 for t in v)))

    def _serve(self, s, fn, limit=128):
        slots = threading.BoundedSemaphore(limit)
        def loop():
            while True:
                try:
                    c, _ = s.accept()
                except OSError:
                    time.sleep(0.1); continue
                if not slots.acquire(blocking=False):
                    c.close(); continue
                try:
                    threading.Thread(target=self._wrap, args=(fn, c, slots), daemon=True).start()
                except RuntimeError:
                    c.close(); slots.release()
        threading.Thread(target=loop, daemon=True).start()

    def _wrap(self, fn, c, slots=None):
        try:
            fn(c)
        except (OSError, ValueError, RecursionError, queue.Empty, queue.Full):
            pass
        finally:
            c.close()
            if slots:
                slots.release()

    def _save(self, path, obj):
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f)
            f.flush(); os.fsync(f.fileno())
        os.replace(path + ".tmp", path)

    def _key(self, name):
        p = os.path.join(self.paths.state, name)
        if not os.path.lexists(p):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                write_all(fd, os.urandom(32).hex().encode()); os.fsync(fd)
            finally:
                os.close(fd)
        k = read_private(p, 4096)
        if len(k) < 32:
            raise PermissionError(f"{p} 過短")
        return k

    def persist(self):
        if self.gate.known_dirty or self.det.ultra_dirty or self.gate.policy.dirty or self.learned_dirty:
            try:
                self._save(self.mem, {"devices": self.gate.devices, "policy": self.gate.policy.dump(), "learned": self.learned, "known": self.gate.known, "guard_used": self.gate.guard_last, "ultra": dict(self.det.ultra)})
            except OSError as e:
                print(f"狀態寫入失敗：{e}", file=sys.stderr); return
            self.gate.policy.dirty = self.learned_dirty = False
            self.gate.known_dirty = self.det.ultra_dirty = False

    def _ask(self, op, q):
        box = queue.Queue(1)
        q["deadline"] = time.monotonic() + (2.8 if op == "check" else 5)
        try:
            self.q.put_nowait(("hook", op, q, box))
        except queue.Full:
            return None
        try:
            return box.get(timeout=5)
        except queue.Empty:
            return None

    def _hook_conn(self, c):
        line = _readline(c, 4096)
        r = collect.parse_hook(line)
        j = json.loads(line) if r else {}
        op = j.get("op")
        if op in ("check", "report", "revocations"):
            _, uid, _ = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            svc = "ssh" if uid == 0 and j.get("service") == "ssh" else r[3]
            dev = j.get("device") if isinstance(j.get("device"), str) else ""
            res = self._ask(op, {"ip": r[0], "user": r[1], "ok": r[2], "svc": svc, "device": clean_str(dev[:256]), "pwfp": j.get("pwfp")})
            if res is not None:
                c.sendall((json.dumps(res) + "\n").encode())
            return
        if r:
            try:
                self.q.put_nowait(("auth", time.time(), *r))
            except queue.Full:
                pass

    def _ctl_conn(self, c):
        _, uid, _ = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 0:
            return
        req = json.loads(_readline(c))
        box = queue.Queue(1)
        self.q.put(("ctl", req, box), timeout=5)
        c.settimeout(10)
        c.sendall((json.dumps(box.get(timeout=60), ensure_ascii=False) + "\n").encode("utf-8", "backslashreplace"))

    def _subj(self, s):
        from .util import norm_ip
        return s if s.startswith(("acct:", "dev:", "proc:", "local:")) else norm_ip(s)

    def command(self, req):
        if not isinstance(req, dict):
            return {"ok": False, "msg": "格式錯誤"}
        g, cmd, by = self.gate, req.get("cmd"), str(req.get("by", "root"))[:64]
        g.expire()
        if cmd == "status":
            return {"ok": True, "version": VERSION, "mode": g.mode, "uptime": int(time.time() - self.started),
                    "sources": self.active, "events": self.counts, "integrity_errors": self.integrity,
                    "storm": g.policy.storm, "learned": g_learned(self), "egress": {u: sorted(p["allow"]) for u, p in g.pol.items()}, "bans": g.bans, "login_holds": g.holds, "guarded_accounts": g.guards, "rate_limited": g.slows, "permanent": g.perms, "egress_cut": list(g.cuts),
                    "locked": list(g.locks), "pending": list(g.pending.values()), "pending_summary": g.pending_summary(), "jitter_hash": self.jitter_hash, "log_segments": len(self.log.segment_files()), "log_rows": len(self.log.rows())}
        if cmd == "approve":
            if self.integrity:
                return {"ok": False, "msg": "規則文件或程式碼雜湊不符，拒絕審批"}
            n = len(g.revoked)
            r = g.decide(req.get("id"), True, req.get("phrase", ""), by)
            for ev in g.revoked[n:]:
                for url in self.cfg["hooks"]["callbacks"]:
                    hooks.callback(url, self.cbkey, {"event": "revoke", **ev})
            return r
        if cmd == "egress-learn":
            u = str(req.get("user", ""))
            try:
                g.check("egress_enable", u)
            except Refused as e:
                return {"ok": False, "msg": str(e)}
            allow = sorted(self.learned.get(u, {}))
            rid = g.request("egress_enable", u, f"依學習到的 {len(allow)} 個目的地啟用連外管制", evidence={"allow": allow}, by=by)
            return {"ok": bool(rid), "msg": rid or "未建立"}
        if cmd == "lights":
            return {"ok": True, **g.lights.report(self._subj(req.get("subject", "")))}
        if cmd == "waive":
            return g.waive(self._subj(req.get("subject", "")), str(req.get("which", "")), str(req.get("reason", "")), by)
        if cmd == "deny":
            return g.decide(req.get("id"), False, "", by)
        if cmd == "rotate_log":
            dst = self.log.rotate()
            return {"ok": True, "msg": f"已輪替至 {dst.name}" if dst else "目前紀錄為空，無須輪替"}
        if cmd == "unban":
            return g.release(str(req.get("target", "")), by)
        if cmd == "request":
            a, t = req.get("action"), str(req.get("target", ""))
            try:
                if a == "kill_process" and t.isdigit():
                    t = f"{t}@{proc_start(int(t))}"
                g.check(a, t)
                ev = None
                if a == "purge":
                    ev = g.purge_evidence(g.check(a, t))
                rid = g.request(a, t, str(req.get("reason") or "管理者手動提出"), evidence=ev, by=by)
            except Refused as e:
                return {"ok": False, "msg": str(e)}
            return {"ok": bool(rid), "msg": rid or "未建立（已在處置中或佇列已滿）"}
        return {"ok": False, "msg": "未知指令"}

    def dispatch(self, ev):
        kind = ev[0]
        if kind == "egress_refresh":
            try:
                if self.gate.pol:
                    self.gate.egress.apply(self.gate._polmap(), fresh=False)
            except Exception as e:
                print(f"連外規則更新失敗：{e}", file=sys.stderr)
            return
        if kind == "hook":
            if ev[1] == "check" and "deadline" in ev[2] and time.monotonic() > ev[2]["deadline"]:
                ev[3].put(None); return      # 對方已放棄，不再占用名額
            try:
                ev[3].put(self.hook(ev[1], ev[2]))
            except LogError:
                raise
            except Exception as e:
                print(f"掛勾錯誤：{e!r}", file=sys.stderr); ev[3].put(None)
            return
        if kind == "auth" and ev[5] == "ssh" and 0 <= time.time() - self.pam_seen.get(ev[2], -1e18) < 30:
            return                 # PAM 已同步回報，不重複計算
        if kind == "ctl":
            try:
                ev[2].put(self.command(ev[1]))
            except LogError:
                raise
            except Exception as e:
                ev[2].put({"ok": False, "msg": f"錯誤：{e}"})
            return
        self.counts[kind] = self.counts.get(kind, 0) + 1
        if kind == "proc" and self.hw and len(ev) >= 7 and hardware.msr_command(ev[6], ev[5]):
            self.hw_exec = (time.time(), ev[2])
            self.hw_tamper("msr_load", "msr", ev[2], "執行 " + " ".join(ev[6])[:200])
        try:
            ds = getattr(self.det, kind)(*ev[1:])
        except (ValueError, TypeError, IndexError, ZeroDivisionError, OverflowError) as e:
            self.counts["errors"] = self.counts.get("errors", 0) + 1
            print(f"略過無法處理的 {kind} 事件：{e!r}", file=sys.stderr); return
        if ds and getattr(self, "lin", None):
            for d in ds:
                try:
                    f = (self.writer.get(d["evidence"]["path"]) if self.writer else None) if kind == "newfile" else \
                        self.lin.facts(d["evidence"]["pid"]) if kind == "proc" else None
                except Exception:
                    f = None
                if f:
                    d["evidence"]["origin"] = f
                    self.facts[d["key"]] = f
                    if len(self.facts) > 2000:
                        del self.facts[next(iter(self.facts))]
        self.feed(ds)

    def feed(self, ds):
        if not ds:
            return
        for d in ds:
            self._attribute(d)       # 先連好，V=0 的清單才會完整
        self.gate.handle_all(ds)
        self.relink()

    def _attribute(self, d):
        facts = getattr(self, "facts", {})
        f = facts.get(d["key"]) or {}
        w = self.cfg["lights"]["link_window_seconds"]
        if d["rule"] == "webshell_file":
            p = d["evidence"]["path"]
            if f.get("ssh_peer"):
                self.gate.link(f["ssh_peer"], "files", p, f"recorded:fanotify pid={f['pid']} uid={f.get('uid')} via ssh session")
                return
            self.recent_files = (self.recent_files + [(d["ts"], p)])[-100:]
            self.relink()
        elif d["rule"] in ("web_spawn", "reverse_shell", "tunnel"):
            u = d["evidence"].get("user")
            if f.get("ssh_peer"):
                self.gate.link(f["ssh_peer"], "procs", d["key"], f"recorded:lineage uid={f.get('uid')} via ssh session")
                return
            anc = {x[x.rindex("[") + 1:-1] for x in f.get("lineage", [])[1:]}
            for s, ln in list(self.gate.links.items()):
                if anc & ln["procs"]:
                    self.gate.link(s, "procs", d["key"], "recorded:child of linked process")
                    continue
                if u in ln["accounts"]:
                    self.gate.link(s, "procs", d["key"], "inferred:runs as compromised account")
                    continue
                names = {os.path.basename(x).lower() for x in ln["files"]}
                if u in self.det.web_accounts and any(n in names and -5 <= d["ts"] - t <= w for t, n in self.det.seen_paths.get(s, ())):
                    self.gate.link(s, "procs", d["key"], f"inferred:timing (recorded uid={f.get('uid', '?')})")

    def relink(self):
        """沒有直接證據時，把新腳本檔連到存取過同名檔案的可疑來源，並標明是推測。"""
        if not self.recent_files:
            return
        w = self.cfg["lights"]["link_window_seconds"]
        now = time.time()
        facts = getattr(self, "facts", {})
        self.recent_files = [(t, p) for t, p in self.recent_files if now - t < w]
        for t, p in self.recent_files:
            name = os.path.basename(p).lower()
            f = facts.get(p)
            basis = f"inferred:web log (recorded writer pid={f['pid']} uid={f.get('uid', '?')})" if f else "inferred:web log (no writer record)"
            for s in [s for s in self.det.seen_paths if s in self.gate.lights.h]:
                if any(n == name and abs(ts - t) <= w for ts, n in self.det.seen_paths.get(s, ())):
                    self.gate.link(s, "files", p, basis)

    def feed_dev(self, ds, ip, device):
        """已驗證裝置自己的違規記在該裝置上，不連累同一 IP。"""
        if not ds or not self.gate.device_ok(device):
            return self.feed(ds)
        from . import lights as L6
        g, k = self.gate, self.gate._dev(device)
        d = L6.pick(ds).get(ip)
        rest = [x for x in ds if x["src"] != ip]
        for x in ds:
            if x["src"] == ip:
                n = g.handle({**x, "action": "log", "proposals": []})
                if x is d and g.lc["enabled"]:
                    bit = L6.RULE_BITS[x["rule"]]
                    g._w("violation", subject=k, bit=bit, rule=x["rule"], ref=n, reason=x["reason"][:200], v=L6.clear(g.lights.value(k), bit), at=g.clock(), ip=ip)
        self.feed(rest)

    def denied(self, ip, why):
        self.counts["denied"] = self.counts.get("denied", 0) + 1
        if why in ("banned", "mask", "recidivist"):
            now = time.time()
            cap(self.gate.blocked_at, 50000)
            t0 = self.gate.blocked_at.setdefault(ip, now)
            if now - t0 >= self.cfg["rules"]["no_backoff"]["grace_seconds"]:
                self.feed(self.det.retry(now, ip))

    def hook(self, op, q):
        g, det, now, ip = self.gate, self.det, time.time(), q["ip"]
        dec = self.cfg["deception"]
        if op == "revocations":
            return {"revoked": g.revoked[-100:]}
        if op == "check":
            if q["svc"] == "ssh":
                cap(self.pam_seen, 20000)
                self.pam_seen[ip] = now      # 被擋下的嘗試 sshd 也會記成失敗，不重複計算
            if (q["user"] in det.honey or q["user"] == det.bait.get("user")) and not g._shielded(ip):
                self.feed(det.auth(now, ip, q["user"], False, q["svc"], sync=True))
                return {"allow": g.mode != "enforce", "reason": "denied"}
            allow, why = g.login_check(ip, q["user"], q["device"], q["svc"])
            if not allow:
                self.denied(ip, why)
            return {"allow": allow, "reason": why}
        if op == "report":
            self.counts["auth"] = self.counts.get("auth", 0) + 1
            if q["svc"] == "ssh":
                self.pam_seen[ip] = now
            user, pol = q["user"][:128], g.policy
            pol.release(ip, q["svc"])
            known = g.is_known(ip, user, q["device"])
            if q["ok"]:
                pol.stale.drop(ip, user)
            elif pol.stale.seen(ip, user, q.get("pwfp")):
                g.login_done(ip, user, False, False)
                self.counts["stale"] = self.counts.get("stale", 0) + 1
                if now - self.warned.get((ip, user), 0) > 3600:
                    if len(self.warned) > 5000:
                        self.warned.clear()
                    self.warned[(ip, user)] = now
                    self.log.write("stale_client", src=ip, user=user, service=q["svc"], reason="重複送出同一個錯誤密碼，視為存了舊密碼的用戶端")
                return {"ok": True, "stale": True}
            elif not known and not g._shielded(ip):
                pol.failed(ip, user, q["svc"])
            # 這個來源或裝置以前就成功登入過此帳號，不因別人的攻擊而受罰
            ds = [] if q["ok"] and known else det.auth(now, ip, user, q["ok"], q["svc"], sync=True)
            g.login_done(ip, user, q["ok"], bool(ds), q["device"])
            self.feed_dev(ds, ip, q["device"])
            return {"ok": True}
        # nginx
        pr = getattr(self, "proxy", None)
        if pr and pr.enabled:
            try:
                ip, via_proxy, warn = pr.resolve(ip, q.get("proxy_headers"))
            except proxy.ProxyHeaderError as e:
                self._proxy_warn(now, "proxy_bad_header", ip, str(e))
                return {"error": "bad_proxy_header"}
            if warn:
                self._proxy_warn(now, "proxy_spoof", ip, warn)
            if via_proxy:
                g.mark_proxied(ip)
        dev = q.get("device", "")
        feed = lambda ds: self.feed_dev(ds, ip, dev)
        tok = det.bait.get("token")
        if tok and (tok in q["cred"] or tok in q["uri"] or (q["user"] and q["user"] == det.bait.get("user"))):
            feed(det.bait_used(now, ip, "web"))
        elif q["user"] and q["user"] in det.honey:
            feed(det.auth(now, ip, q["user"], False, "web", sync=True))
        from urllib.parse import unquote
        path = _norm_path(unquote(unquote(q["uri"].split("?", 1)[0])).lower())
        if det.is_trap(path):
            feed(det.trap(now, ip, path))
            if op == "trap":
                return {"body": hooks.bait_body(det.bait) if det.bait and path == dec["bait_path"].lower() else ""}
        if op == "trap":
            return {"body": ""}
        h = self.cfg["hooks"]
        area = q["area"] if q["area"] in ("web", "login", "admin") else \
            "admin" if any(path.startswith(p.lower()) for p in h["admin_prefixes"]) else \
            "login" if any(path.startswith(p.lower()) for p in h["login_prefixes"]) else "web"
        if area == "login" and q["user"]:
            allow, why = g.login_check(ip, q["user"], dev)
            if allow:
                g.login_done(ip, q["user"], False, False)   # nginx 不會回報結果，所以不保留進行中名額
        else:
            allow, why = g.access(ip, area, q["authed"], q["mfa"], dev)
        if not allow:
            self.denied(ip, why)
        r = {"allow": allow, "reason": why}
        if dec["tarpit"] and g.mode == "enforce" and bin(g.lights.value(ip)).count("1") <= dec["tarpit_max_lit"]:
            r["delay"] = min(30, dec["tarpit_seconds"])
        return r

    def _proxy_warn(self, now, kind, peer, reason):
        key = (kind, peer)
        if now - self.proxy_warned.get(key, 0) > 300:
            cap(self.proxy_warned, 5000)
            self.proxy_warned[key] = now
            self.log.write(kind, src=peer, reason=reason[:200])

    def proxy_upkeep(self, mono):
        if not (self.proxy.enabled and self.proxy.cf_enabled and self.proxy.cf_cache):
            return
        if mono < self.next_cf_refresh:
            return
        self.next_cf_refresh = mono + min(300, self.proxy.cf_cache.refresh_seconds)
        if not self.proxy.cf_cache.needs_refresh():
            return
        def work():
            ok, err = self.proxy.cf_cache.refresh()
            if not ok:
                print(f"Cloudflare IP 網段更新失敗（沿用舊快取）：{err}", file=sys.stderr)
        threading.Thread(target=work, daemon=True).start()

    def poll_files(self):
        now = time.time()
        for kind, t in self.tails:
            for line in t.lines():
                if kind == "web":
                    pr = getattr(self, "proxy", None)
                    try:
                        r = collect.parse_web(line, pr if (pr and pr.enabled) else None)
                    except proxy.ProxyHeaderError as e:
                        self._proxy_warn(now, "proxy_bad_header", "log", str(e))
                        continue
                    if r:
                        ts = r[0] if now - 86400 <= r[0] <= now + 300 else now   # 離譜的時間戳改用現在
                        self.dispatch(("web", ts, *r[1:]))
                elif kind == "ssh":
                    r = collect.parse_syslog(line)
                    if r:
                        self.dispatch(("auth", now, *r, "ssh"))
                else:
                    r = collect.parse_hook(line)
                    if r:
                        self.dispatch(("auth", now, *r))

    def egress_upkeep(self):
        g, c = self.gate, self.cfg["egress"]
        if g.mode != "enforce" or self.integrity:
            return
        if c["auto_propose"]:
            asked = None
            for u, m in self.learned.items():
                allow = sorted(k for k, v in m.items() if v == "monitor")
                if allow and u not in g.pol and u not in g.cuts:
                    if asked is None:
                        asked = {r["data"]["target"] for r in self.log.rows() if r["event"] == "requested" and r["data"]["action"] == "egress_enable"}
                    if u not in asked:
                        g.request("egress_enable", u, f"依監看期間學到的 {len(allow)} 個目的地啟用連外管制（請確認沒有可疑位址）", evidence={"allow": allow})
        pol = g._polmap()
        if any("/" not in a for v in pol.values() for a in v) and time.monotonic() >= getattr(self, "next_dns", 0):
            self.next_dns = time.monotonic() + c["refresh_seconds"]
            def work():
                try:
                    g.egress.expand(pol)
                    self.q.put(("egress_refresh",))
                except Exception as e:
                    print(f"網域更新失敗：{e}", file=sys.stderr)
            threading.Thread(target=work, daemon=True).start()

    # ---------- 硬體防線 ----------
    def hw_subject(self, pid):
        """回傳 (燈號主體, 事實)。SSH 連線來的程序記在該來源 IP；否則記在程序本身。"""
        if not pid:
            return "local:unknown", {}
        try:
            f = self.lin.facts(pid) if self.lin else {}
        except Exception:
            f = {}
        if f.get("ssh_peer"):
            try:
                shielded = self.gate._shielded(f["ssh_peer"])
            except ValueError:
                shielded = False
            if not shielded:
                return f["ssh_peer"], f
            f = dict(f, shielded_peer=f["ssh_peer"])   # 管理者白名單來源不扣燈號，改記在程序上
        if f.get("start") is not None:
            return f"proc:{pid}@{f['start']}", f
        return f"proc:{pid}", f

    def hw_tamper(self, what, target, pid, detail):
        now = time.time()
        subj, f = self.hw_subject(pid)
        key = (what, target, subj)
        if now - self.hw_recent.get(key, -1e18) < 60:
            return
        self.hw_recent = {k: v for k, v in self.hw_recent.items() if now - v < 60}
        self.hw_recent[key] = now
        names = {"msr_load": "載入 msr 模組", "msr_access": "開啟 CPU MSR 裝置", "boot_write": "修改開機設定"}
        basis = ("recorded:/proc fd scan" if detail.startswith("程序開著") else "recorded:fanotify/exec") if pid else "unknown:no process record"
        ev = {"what": what, "path": target, "pid": pid, "detail": detail[:300], "basis": basis,
              "uid": f.get("uid"), "lineage": f.get("lineage", []), "ssh_peer": f.get("ssh_peer")}
        d = Detection("hardware_tamper", f"hw:{what}:{target}:{subj}", f"{names[what]}：{target}（主體 {subj}）",
                      ev, now, subj, "log", proposals=[("review_hardware", target)])
        self.counts["hardware"] = self.counts.get("hardware", 0) + 1
        self.gate.handle_all([d])

    def hw_poll(self, mono):
        paths = tuple(self.cfg["hardware"]["boot_paths"])
        if self.hw_watch.fd >= 0:
            self.hw_watch.mark()
        while True:
            try:
                ts, what, path, pid = self.hwq.get_nowait()
            except queue.Empty:
                break
            self.hw_tamper(what, path, pid, "fanotify")
        loaded = hardware.msr_loaded()
        if loaded and self.hw_msr is False:
            if self.hw_exec and time.time() - self.hw_exec[0] < 60:
                pass       # 已由 modprobe/insmod 的執行事件記錄並歸屬
            else:
                self.hw_tamper("msr_load", "msr", None, "msr 模組從未載入變為已載入")
        if loaded is not None:
            self.hw_msr = loaded
        holders = hardware.msr_fd_holders()
        cur = set()
        for pid, path in holders:
            start = proc_start(pid)
            cur.add((pid, start))
            if (pid, start) not in self.hw_fds:
                self.hw_tamper("msr_access", path, pid, "程序開著 MSR 裝置（/proc 輪詢）")
        self.hw_fds = cur
        snap = hardware.boot_snapshot(paths)
        for c in hardware.boot_changes(self.hw_boot, snap):
            if not any(k[0] == "boot_write" and (c == k[1] or c.startswith(k[1].rstrip("/") + "/") or k[1].startswith(c.rstrip("/") + "/"))
                       for k in self.hw_recent):
                self.hw_tamper("boot_write", c, None, "內容雜湊改變")
        self.hw_boot = snap
        ok, total, detail = hardware.edac()
        if ok:
            delta = self.hw_spike.update(mono, total)
            if delta is not None:
                self.log.write("hardware_alert", what="edac_ce_spike", corrected=total, increase=delta,
                               window_seconds=self.cfg["hardware"]["edac_window_seconds"], controllers=detail,
                               reason="ECC 修正錯誤在觀察期間內暴增，可能是記憶體故障或 Rowhammer 類活動，需人工判讀")
        elif self.hw_edac:
            self.log.write("hardware_alert", what="edac_unavailable", reason="EDAC 計數器消失，無法偵測")
        self.hw_edac = ok

    def pm_poll(self, mono):
        """選用的可疑程序監看：只寫 HMAC 紀錄 hardware_warn，不扣燈號、不提出處置。"""
        pc = self.cfg["hardware"]["perfmon"]
        pm = self.pm
        prev, pm["last"] = pm["last"], mono
        elapsed = None if prev is None else mono - prev
        alive = set()
        pids = sorted(int(p) for p in os.listdir("/proc") if p.isdigit())[: int(pc["max_processes"]) * 4]
        for pid in pids:
            if len(alive) >= int(pc["max_processes"]):
                break
            start = proc_start(pid)
            if start is None:
                continue
            key = (pid, start)
            c = pm["counters"].get(key)
            if c is None:
                try:
                    c = perfmon.ProcCounters(pid)
                except OSError:
                    continue
                pm["counters"][key] = c
            alive.add(key)
            try:
                d = c.delta()
            except OSError:
                c.close(); pm["counters"].pop(key, None); alive.discard(key)
                continue
            if d is None or not elapsed:
                continue
            hit = pm["tracker"].update(key, d[0], d[1], elapsed)
            if hit:
                self.log.write("hardware_warn", what="perfmon_suspect", level="warn", subject=f"proc:{pid}@{start}",
                               comm=proc_comm(pid), misses_per_sec=hit["misses_per_sec"], miss_ratio=hit["miss_ratio"],
                               samples=hit["samples"],
                               reason="程序的快取未命中持續偏高，可能是 Rowhammer 類活動，也可能是吃記憶體的正常程式；只記錄，需人工判讀")
        for key in [k for k in pm["counters"] if k not in alive]:
            pm["counters"].pop(key).close()
        pm["tracker"].forget(alive)

    def run(self):
        stop = []
        signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
        signal.signal(signal.SIGINT, lambda *_: stop.append(1))
        nxt_host = nxt_files = nxt_gc = 0
        while not stop:
            try:
                self.dispatch(self.q.get(timeout=0.2))
                for _ in range(2000):
                    self.dispatch(self.q.get_nowait())
            except queue.Empty:
                pass
            try:
                self.poll_files()
            except OSError as e:
                print(f"讀取紀錄檔失敗：{e}", file=sys.stderr)
            now, mono = time.time(), time.monotonic()   # 排程用單調時鐘，不受校時影響
            if mono >= nxt_host:
                nxt_host = mono + self.cfg["sources"]["poll_seconds"]
                self.gate.expire()
                self.relink()
                if self.procs:
                    self.procs.poll()
                if self.observe:
                    try:
                        seen = self.nft.observed()
                    except Exception as e:
                        seen = []; print(f"讀取連外觀察失敗：{e}", file=sys.stderr)
                    for dst, port, uid in seen:
                        u = self.uids.get(uid) or (uid if uid in self.uids.values() else None)
                        if u:
                            if self.cfg["egress"]["learn"] and u not in self.gate.pol:
                                L_ = self.learned.setdefault(u, {})
                                net = dst + ("/128" if ":" in dst else "/32")
                                if net not in L_ and len(L_) < 200:
                                    L_[net] = self.gate.mode; self.learned_dirty = True
                            if u in self.gate.pol:
                                continue       # 已由連外管制處理
                            for d in self.det.outbound(now, u, dst, port):
                                self.counts["outbound"] = self.counts.get("outbound", 0) + 1
                                self.gate.handle(d)
            if self.files and mono >= nxt_files:
                nxt_files = mono + self.cfg["rules"]["webshell_file"]["rescan_seconds"]
                if self.writer and self.writer.fd >= 0:
                    self.writer.mark()
                for p, owner in self.files.poll():
                    self.dispatch(("newfile", now, p, owner))
            if self.hw and mono >= self.hw_next:
                self.hw_next = mono + self.cfg["hardware"]["poll_seconds"]
                try:
                    self.hw_poll(mono)
                except Exception as e:
                    print(f"硬體防線檢查失敗：{e!r}", file=sys.stderr)
            if self.pm and mono >= self.pm["next"]:
                self.pm["next"] = mono + pc_interval(self)
                try:
                    self.pm_poll(mono)
                except Exception as e:
                    print(f"可疑程序監看失敗：{e!r}", file=sys.stderr)
            if mono >= getattr(self, "next_up", 0):
                self.next_up = mono + min(60, self.cfg["egress"]["refresh_seconds"])
                self.egress_upkeep()
                self.proxy_upkeep(mono)
            if mono >= nxt_gc:
                nxt_gc = mono + 60
                self.det.gc(now)
                self.gate.policy.gc()
                self.gate.retention()
                self.persist()
                self.pam_seen = {k: t for k, t in self.pam_seen.items() if now - t < 60}
        if self.journal:
            self.journal.stop()
        # 停止時刻意保留 nft 規則：暫時封鎖會自己到期，已批准的處置在重啟後由紀錄重建
        self.persist()
        self.log.write("stopped")


def main():
    try:
        Daemon(Paths()).run()
    except (LogError, config.ConfigError, PermissionError) as e:
        print(f"charter-shield 停止：{e}", file=sys.stderr)
        sys.exit(78)


def pc_interval(d):
    return d.cfg["hardware"]["perfmon"]["interval_seconds"]
