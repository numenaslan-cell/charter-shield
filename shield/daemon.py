"""常駐程式：收集事件 → 偵測 → 閘門。單一執行緒處理，CLI 透過 root 專用 socket 下指令。"""
import grp, json, os, queue, signal, socket, struct, sys, threading, time
from . import VERSION, collect, config, hooks, integrity
from .auditlog import AuditLog, LogError
from .detect import Detector
from .firewall import Egress, Nft, NullFirewall
from collections import defaultdict
from .gate import Gate, Host, Refused, proc_start


class Paths:
    def __init__(self, base=""):
        self.conf = base + "/etc/agent-shield/config.json"
        self.pin = base + "/etc/agent-shield/constitution.sha256"
        self.state = base + "/var/lib/agent-shield"
        self.run = base + "/run/agent-shield"
        self.ctl = self.run + "/ctl.sock"
        self.hook = self.run + "/hook.sock"


def _listen(path, mode, gid=0):
    if os.path.exists(path):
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
    c.settimeout(3)
    buf = b""
    while b"\n" not in buf and len(buf) < limit:
        d = c.recv(4096)
        if not d:
            break
        buf += d
    return buf.split(b"\n")[0].decode("utf-8", "replace")


class Daemon:
    def __init__(self, paths):
        self.paths = paths
        self.cfg = config.load(paths.conf)
        self.log = AuditLog(paths.state)
        errs = integrity.check(pin=paths.pin)
        self.integrity = errs
        mode = "monitor" if errs else self.cfg["mode"]
        self.det = Detector(self.cfg)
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
        self.gate = Gate(self.cfg, self.log, self.nft if mode == "enforce" else NullFirewall(), host, mode=mode,
                         egress=Egress(self.cfg) if mode == "enforce" else None)
        self.mem = os.path.join(paths.state, "memory.json")
        try:
            with open(self.mem) as f:
                m = json.load(f)
            self.gate.known = m.get("known", {}); self.gate.guard_last = m.get("guard_used", {}); self.det.ultra = defaultdict(list, m.get("ultra", {}))
        except (OSError, ValueError):
            pass
        dec = self.cfg["deception"]
        self.det.honey = {u for u in self.det.honey if host.uid(u) is None}   # 真實存在的帳號絕不當誘餌
        if dec["enabled"] and dec["bait_path"]:
            bp = os.path.join(paths.state, "bait.json")
            if not os.path.exists(bp):
                self._save(bp, hooks.new_bait())
            with open(bp) as f:
                self.det.bait = json.load(f)
        self.recent_files = []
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
            self.active.append("proc:" + ("netlink" if self.procs.live else "poll"))
            self.files = collect.FileWatch(self.cfg["host"]["web_roots"], self.cfg["rules"]["webshell_file"]["extensions"])
            self.active.append("files")
            if self.observe:
                self.active.append("outbound:nft")
        os.makedirs(paths.run, exist_ok=True)
        os.chmod(paths.run, 0o755)
        self._serve(_listen(paths.ctl, 0o600), self._ctl_conn)
        if src["login_hook_group"]:
            self._serve(_listen(paths.hook, 0o660, grp.getgrnam(src["login_hook_group"]).gr_gid), self._hook_conn)
        else:
            self._serve(_listen(paths.hook, 0o600), self._hook_conn)     # PAM 掛勾以 root 連線
        self.active.append("hook:socket")
        if self.cfg["hooks"]["http_listen"]:
            hooks.serve(self.cfg["hooks"]["http_listen"], self._ask, dec["tarpit_max_concurrent"])
            self.active.append("http:" + self.cfg["hooks"]["http_listen"])
        self.log.write("started", version=VERSION, mode=mode, sources=self.active, integrity_errors=errs,
                       constitution=integrity.sha(config.ROOT / "CONSTITUTION.md") if (config.ROOT / "CONSTITUTION.md").exists() else "",
                       config=integrity.sha(paths.conf))

    def _serve(self, s, fn):
        def loop():
            while True:
                c, _ = s.accept()
                threading.Thread(target=self._wrap, args=(fn, c), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()

    def _wrap(self, fn, c):
        try:
            fn(c)
        except (OSError, ValueError):
            pass
        finally:
            c.close()

    def _save(self, path, obj):
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f)
        os.replace(path + ".tmp", path)

    def persist(self):
        if self.gate.known_dirty or self.det.ultra_dirty:
            self._save(self.mem, {"known": self.gate.known, "guard_used": self.gate.guard_last, "ultra": dict(self.det.ultra)})
            self.gate.known_dirty = self.det.ultra_dirty = False

    def _ask(self, op, q):
        box = queue.Queue(1)
        self.q.put(("hook", op, q, box))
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
            res = self._ask(op, {"ip": r[0], "user": r[1], "ok": r[2], "svc": svc, "device": dev[:256]})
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
        self.q.put(("ctl", req, box))
        c.sendall((json.dumps(box.get(timeout=60), ensure_ascii=False) + "\n").encode())

    def _subj(self, s):
        from .util import norm_ip
        return s if s.startswith("acct:") else norm_ip(s)

    def command(self, req):
        g, cmd, by = self.gate, req.get("cmd"), str(req.get("by", "root"))[:64]
        g.expire()
        if cmd == "status":
            return {"ok": True, "version": VERSION, "mode": g.mode, "uptime": int(time.time() - self.started),
                    "sources": self.active, "events": self.counts, "integrity_errors": self.integrity,
                    "egress": {u: sorted(p["allow"]) for u, p in g.pol.items()}, "bans": g.bans, "login_holds": g.holds, "guarded_accounts": g.guards, "rate_limited": g.slows, "permanent": g.perms, "egress_cut": list(g.cuts),
                    "locked": list(g.locks), "pending": list(g.pending.values()), "log_rows": len(self.log.rows())}
        if cmd == "approve":
            if self.integrity:
                return {"ok": False, "msg": "規則文件或程式碼雜湊不符，拒絕審批"}
            return g.decide(req.get("id"), True, req.get("phrase", ""), by)
        if cmd == "lights":
            return {"ok": True, **g.lights.report(self._subj(req.get("subject", "")))}
        if cmd == "waive":
            return g.waive(self._subj(req.get("subject", "")), str(req.get("which", "")), str(req.get("reason", "")), by)
        if cmd == "deny":
            return g.decide(req.get("id"), False, "", by)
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
                    ln = g.links.get(g.check(a, t), {})
                    ev = {k: sorted(ln.get(k, ())) for k in ("accounts", "files", "procs")}
                rid = g.request(a, t, str(req.get("reason") or "管理者手動提出"), evidence=ev, by=by)
            except Refused as e:
                return {"ok": False, "msg": str(e)}
            return {"ok": bool(rid), "msg": rid or "未建立（已在處置中或佇列已滿）"}
        return {"ok": False, "msg": "未知指令"}

    def dispatch(self, ev):
        kind = ev[0]
        if kind == "hook":
            try:
                ev[3].put(self.hook(ev[1], ev[2]))
            except LogError:
                raise
            except Exception as e:
                print(f"掛勾錯誤：{e!r}", file=sys.stderr); ev[3].put(None)
            return
        if kind == "auth" and ev[5] == "ssh" and time.time() - self.pam_seen.get(ev[2], 0) < 30:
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
        self.feed(getattr(self.det, kind)(*ev[1:]))

    def feed(self, ds):
        if not ds:
            return
        self.gate.handle_all(ds)
        self.relink()
        w = self.cfg["lights"]["link_window_seconds"]
        for d in ds:
            if d["rule"] == "webshell_file":
                p = d["evidence"]["path"]
                self.recent_files = (self.recent_files + [(d["ts"], p)])[-100:]
            elif d["rule"] in ("web_spawn", "reverse_shell", "tunnel"):
                u = d["evidence"].get("user")
                for s, ln in list(self.gate.links.items()):
                    names = {os.path.basename(f).lower() for f in ln["files"]}
                    if u in ln["accounts"] or (u in self.det.web_accounts and any(n in names and -5 <= d["ts"] - t <= w for t, n in self.det.seen_paths.get(s, ()))):
                        self.gate.link(s, "procs", d["key"])
        self.relink()

    def relink(self):
        """把新出現的腳本檔連到存取過同名檔案的可疑來源（推測，交由審批者判斷）。"""
        if not self.recent_files:
            return
        w = self.cfg["lights"]["link_window_seconds"]
        now = time.time()
        self.recent_files = [(t, p) for t, p in self.recent_files if now - t < w]
        for t, p in self.recent_files:
            name = os.path.basename(p).lower()
            for s in list(self.gate.lights.h):
                if any(n == name and abs(ts - t) <= w for ts, n in self.det.seen_paths.get(s, ())):
                    self.gate.link(s, "files", p)

    def denied(self, ip, why):
        self.counts["denied"] = self.counts.get("denied", 0) + 1
        if why in ("banned", "mask", "recidivist"):
            now = time.time()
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
                self.pam_seen[ip] = now      # 被擋下的嘗試 sshd 也會記成失敗，不重複計算
            if q["user"] in det.honey or q["user"] == det.bait.get("user"):
                self.feed(det.auth(now, ip, q["user"], False, q["svc"], sync=True))
                return {"allow": g.mode != "enforce", "reason": "denied"}
            allow, why = g.login_check(ip, q["user"], q["device"])
            if not allow:
                self.denied(ip, why)
            return {"allow": allow, "reason": why}
        if op == "report":
            self.counts["auth"] = self.counts.get("auth", 0) + 1
            if q["svc"] == "ssh":
                self.pam_seen[ip] = now
            # 這個來源或裝置以前就成功登入過此帳號，不因別人的攻擊而受罰
            ds = [] if q["ok"] and g.is_known(ip, q["user"], q["device"]) else det.auth(now, ip, q["user"], q["ok"], q["svc"], sync=True)
            g.login_done(ip, q["user"], q["ok"], bool(ds), q["device"])
            self.feed(ds)
            return {"ok": True}
        # nginx
        tok = det.bait.get("token")
        if tok and (tok in q["cred"] or tok in q["uri"] or (q["user"] and q["user"] == det.bait.get("user"))):
            self.feed(det.bait_used(now, ip, "web"))
        elif q["user"] and q["user"] in det.honey:
            self.feed(det.auth(now, ip, q["user"], False, "web", sync=True))
        from urllib.parse import unquote
        path = unquote(unquote(q["uri"].split("?", 1)[0])).lower()
        if det.is_trap(path):
            self.feed(det.trap(now, ip, path))
            if op == "trap":
                return {"body": hooks.bait_body(det.bait) if det.bait and path == dec["bait_path"].lower() else ""}
        if op == "trap":
            return {"body": ""}
        h = self.cfg["hooks"]
        area = q["area"] if q["area"] in ("web", "login", "admin") else \
            "admin" if any(path.startswith(p.lower()) for p in h["admin_prefixes"]) else \
            "login" if any(path.startswith(p.lower()) for p in h["login_prefixes"]) else "web"
        if area == "login" and q["user"]:
            allow, why = g.login_check(ip, q["user"])
            if allow:
                g.login_done(ip, q["user"], False, False)   # nginx 不會回報結果，所以不保留進行中名額
        else:
            allow, why = g.access(ip, area, q["authed"], q["mfa"])
        if not allow:
            self.denied(ip, why)
        r = {"allow": allow, "reason": why}
        if dec["tarpit"] and g.mode == "enforce" and bin(g.lights.value(ip)).count("1") <= dec["tarpit_max_lit"]:
            r["delay"] = min(30, dec["tarpit_seconds"])
        return r

    def poll_files(self):
        now = time.time()
        for kind, t in self.tails:
            for line in t.lines():
                if kind == "web":
                    r = collect.parse_web(line)
                    if r:
                        self.dispatch(("web", *r))
                elif kind == "ssh":
                    r = collect.parse_syslog(line)
                    if r:
                        self.dispatch(("auth", now, *r, "ssh"))
                else:
                    r = collect.parse_hook(line)
                    if r:
                        self.dispatch(("auth", now, *r))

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
            self.poll_files()
            now = time.time()
            if now >= nxt_host:
                nxt_host = now + self.cfg["sources"]["poll_seconds"]
                self.gate.expire()
                self.relink()
                if self.procs:
                    self.procs.poll()
                if self.observe:
                    for dst, port, uid in self.nft.observed():
                        u = self.uids.get(uid) or (uid if uid in self.uids.values() else None)
                        if u:
                            if u in self.gate.pol:
                                continue       # 已由連外管制處理
                            for d in self.det.outbound(now, u, dst, port):
                                self.counts["outbound"] = self.counts.get("outbound", 0) + 1
                                self.gate.handle(d)
            if self.files and now >= nxt_files:
                nxt_files = now + self.cfg["rules"]["webshell_file"]["rescan_seconds"]
                for p, owner in self.files.poll():
                    self.dispatch(("newfile", now, p, owner))
            if now >= nxt_gc:
                nxt_gc = now + 60
                self.det.gc(now)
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
        print(f"agent-shield 停止：{e}", file=sys.stderr)
        sys.exit(78)
