"""處置閘門：低風險自動、高風險人工批准。所有狀態都能從 HMAC 紀錄重建。"""
import grp, ipaddress, os, pwd, re, secrets, signal, subprocess, time
from collections import deque
from .config import AUTO_ACTIONS, HIGH_RISK
from .util import confirm_matches, in_nets, norm_ip, safe_display

PROTECTED_PROCS = {"systemd", "init", "sshd", "sshd-session", "sshd-auth", "auditd", "dbus-daemon", "systemd-journal"}


class Refused(Exception):
    pass


def proc_start(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return int(f.read().rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def proc_comm(pid):
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return ""


class Host:
    def uid(self, user):
        try:
            return pwd.getpwnam(user).pw_uid
        except KeyError:
            return None

    def is_admin(self, user):
        pw = pwd.getpwnam(user)
        for g in ("sudo", "wheel", "admin", "root"):
            try:
                gr = grp.getgrnam(g)
            except KeyError:
                continue
            if user in gr.gr_mem or pw.pw_gid == gr.gr_gid:
                return True
        return False

    def alive(self, pid, start):
        return proc_start(pid) == start

    def comm(self, pid):
        return proc_comm(pid)

    def kill(self, pid, start):
        fd = os.pidfd_open(pid)          # 先拿 pidfd 再核對啟動時間，避免殺到重用同一 PID 的程序
        try:
            if proc_start(pid) != start:
                raise Refused("程序已結束或 PID 已被重用")
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        finally:
            os.close(fd)

    def expiry(self, user):
        with open("/etc/shadow") as f:
            for line in f:
                p = line.rstrip("\n").split(":")
                if p[0] == user:
                    return p[7]
        raise Refused("找不到帳號")

    def lock(self, user):
        # 帳號到期（-e 1）連金鑰登入一起擋；單用 usermod -L 擋不住金鑰
        subprocess.run(["usermod", "-e", "1", "--", user], check=True, capture_output=True, timeout=30)

    def unlock(self, user, prev):
        subprocess.run(["usermod", "-e", prev if prev else "-1", "--", user], check=True, capture_output=True, timeout=30)

    def local_ips(self):
        out = subprocess.run(["ip", "-o", "addr"], capture_output=True, text=True).stdout
        return [m.split("/")[0] for m in re.findall(r"inet6? (\S+)", out)]


class Gate:
    def __init__(self, cfg, log, fw, host=None, clock=time.time, mode=None):
        self.cfg, self.log, self.fw = cfg, log, fw
        self.host, self.clock = host or Host(), clock
        self.r = cfg["response"]
        self.mode = mode or cfg["mode"]
        self.allow = [ipaddress.ip_network(n, strict=False) for n in cfg["admin_allowlist"]]
        self.protected = set(cfg["protected_accounts"]) | {"root"}
        self.local = set()
        for ip in self.host.local_ips():
            try:
                self.local.add(norm_ip(ip.split("%")[0]))
            except ValueError:
                pass
        self.bans, self.slows, self.perms, self.cuts, self.locks, self.pending = {}, {}, {}, {}, {}, {}
        self.history = {}
        self.holds, self.guards, self.guard_last = {}, {}, {}
        self.known = {}          # user -> 曾成功登入的來源
        self.inflight = {}       # src -> [ts]
        self.recent = deque()
        self.on_forget = lambda ip: None
        self._replay()

    # ---------- 狀態重建 ----------
    def _apply(self, row):
        e, d = row["event"], row["data"]
        if e == "requested":
            self.pending[d["id"]] = dict(d)
        elif e in ("approved", "denied", "expired"):
            self.pending.pop(d["id"], None)
        elif e == "executed" and d.get("mode") == self.mode:
            a, t = d["action"], d["target"]
            if a == "temp_ban":
                self.bans[t] = d["until"]; self.history.setdefault(t, []).append(d["at"])
            elif a == "hold":
                (self.holds if d.get("sync") else self.bans)[t] = d["until"]
            elif a == "guard_account":
                self.guards[t] = d["until"]
            elif a == "rate_limit":
                self.slows[t] = d["until"]
            elif a in ("perm_ban", "block_subnet"):
                self.perms[t] = a
            elif a == "cut_egress":
                self.cuts[t] = d["uid"]
            elif a == "lock_account":
                self.locks[t] = d.get("prev_expiry", "")
        elif e == "released" and d.get("mode") == self.mode:
            t = d["target"]
            for m in (self.bans, self.slows, self.perms, self.cuts, self.locks, self.holds, self.guards):
                m.pop(t, None)

    def _w(self, event, **d):
        row = self.log.write(event, **d)
        self._apply(row)
        return row

    def _replay(self):
        for row in self.log.rows():
            self._apply(row)
        now = self.clock()
        for m, fn in ((self.bans, self.fw.ban), (self.slows, self.fw.slow)):
            for ip, until in list(m.items()):
                if until - now < 1 or self._shielded(ip):
                    del m[ip]
                else:
                    fn(ip, until - now)
        for net in list(self.perms):
            if self._overlaps(ipaddress.ip_network(net)):
                del self.perms[net]
                self._w("released", target=net, mode=self.mode, by="system", reason="與目前的管理者白名單重疊")
            else:
                self.fw.perm(net)
        for u, uid in self.cuts.items():
            self.fw.cut(uid)

    # ---------- 安全檢查 ----------
    def _shielded(self, ip):
        a = ipaddress.ip_address(ip)
        return in_nets(ip, self.allow) or a.is_loopback or a.is_unspecified or a.is_multicast or ip in self.local

    def _overlaps(self, net):
        return any(n.version == net.version and n.overlaps(net) for n in self.allow) or \
            any(ipaddress.ip_address(i).version == net.version and ipaddress.ip_address(i) in net for i in self.local | {"127.0.0.1", "::1"})

    def check(self, action, target):
        """回傳正規化後的目標；不安全就丟 Refused。提出時與批准時各查一次。"""
        try:
            if action in ("temp_ban", "rate_limit", "perm_ban", "hold"):
                if action == "perm_ban" and "/" in str(target):
                    n1 = ipaddress.ip_network(target)
                    if n1.num_addresses != 1:
                        raise Refused("永久封鎖只接受單一 IP")
                    target = str(n1.network_address)
                ip = norm_ip(target)
                if self._shielded(ip):
                    raise Refused("目標在管理者白名單內，或是本機位址")
                return str(ipaddress.ip_network(ip)) if action == "perm_ban" else ip
            if action == "block_subnet":
                net = ipaddress.ip_network(target, strict=False)
                lim = self.r["min_subnet_prefix_v4" if net.version == 4 else "min_subnet_prefix_v6"]
                if net.prefixlen < lim:
                    raise Refused(f"網段太大（最大 /{lim}）")
                if self._overlaps(net):
                    raise Refused("網段涵蓋管理者白名單或本機位址")
                return str(net)
            if action == "kill_process":
                m = re.fullmatch(r"(\d+)@(\d+)", str(target))
                if not m:
                    raise Refused("目標格式應為 PID@啟動時間")
                pid, start = int(m[1]), int(m[2])
                if pid <= 1 or pid in (os.getpid(), os.getppid()):
                    raise Refused("不能終止這個程序")
                if not self.host.alive(pid, start):
                    raise Refused("程序已結束")
                if self.host.comm(pid) in PROTECTED_PROCS:
                    raise Refused("受保護的系統程序")
                return f"{pid}@{start}"
            if action in ("lock_account", "cut_egress"):
                if not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", str(target)):
                    raise Refused("帳號名稱不合法")
                uid = self.host.uid(target)
                if uid is None:
                    raise Refused("本機沒有這個帳號")
                if uid == 0 or target in self.protected or self.host.is_admin(target):
                    raise Refused("受保護的管理帳號")
                if action == "cut_egress" and target not in self.cfg["host"]["web_accounts"]:
                    raise Refused("只能切斷設定中的網頁服務帳號")
                return target
        except ValueError:
            raise Refused("目標格式不合法")
        raise Refused("未知的動作")

    # ---------- 偵測進來 ----------
    def handle(self, det):
        row = self._w("detection", mode=self.mode, **{k: v for k, v in det.items() if k != "key"})
        n = row["n"]
        if det["action"] == "guard_account" and det.get("account"):
            self.guard(det["account"], n)
        elif det["src"] and det["action"] != "log":
            self.auto(det["action"], det["src"], n, sync=bool(det.get("sync")))
        for action, target in det["proposals"]:
            self.request(action, target, det["reason"], n, evidence=det["evidence"])
        return n

    def guard(self, user, ref):
        now = self.clock()
        if self.guards.get(user, 0) > now:
            return False
        if len(self.guards) >= self.r["max_guards"]:
            return False
        self._w("executed", action="guard_account", target=user, ref=ref, mode=self.mode, by="auto", at=now, until=now + self.r["guard_seconds"])
        self.guard_last[user] = 0
        return True

    def login_check(self, ip, user):
        """同步掛勾：應用程式驗證密碼之前先問。回傳 (是否放行, 原因)。"""
        user = user[:128]
        if self.mode != "enforce" or self._shielded(ip):
            return True, ""
        now = self.clock()
        if self.bans.get(ip, 0) > now:
            return False, "banned"
        if self.holds.get(ip, 0) > now:
            return False, "hold"
        fl = [t for t in self.inflight.get(ip, []) if t > now - 10]
        if len(fl) >= self.r["max_inflight_per_source"]:
            return False, "too_many_parallel"
        if self.guards.get(user, 0) > now and ip not in self.known.get(user, ()):
            used = self.guard_last.get(user, 0)
            if used >= self.r["guard_max_attempts"]:
                return False, "account_guard"
            self.guard_last[user] = used + 1
        fl.append(now); self.inflight[ip] = fl
        return True, ""

    def login_done(self, ip, user, ok, flagged):
        user = user[:128]
        fl = self.inflight.get(ip)
        if fl:
            fl.pop()
            if not fl:
                del self.inflight[ip]
        if ok and not flagged:
            if len(self.known) > 100000:
                self.known.clear()
            s = self.known.setdefault(user, [])
            if ip not in s:
                s.append(ip); del s[:-10]

    def auto(self, action, ip, ref, sync=False):
        if action not in AUTO_ACTIONS or action == "guard_account":
            self._w("refused", action=action, target=str(ip), ref=ref, reason="此動作不得自動執行")
            return False
        now = self.clock()
        try:
            ip = self.check(action, ip)
        except Refused as e:
            self._w("refused", action=action, target=str(ip), ref=ref, reason=str(e))
            return False
        if self.bans.get(ip, 0) > now or str(ipaddress.ip_network(ip)) in self.perms:
            return False
        if action == "rate_limit" and self.slows.get(ip, 0) > now:
            return False
        if action == "hold":
            if self.holds.get(ip, 0) > now:
                return False
            secs = self.r["hold_seconds"]
            if not sync:
                try:
                    self.fw.ban(ip, secs)
                except Exception as e:
                    self._w("failed", action=action, target=ip, ref=ref, error=str(e)[:300])
                    return False
            self._w("executed", action=action, target=ip, ref=ref, mode=self.mode, by="auto", at=now, until=now + secs, sync=sync)
            return True
        if action == "temp_ban":
            while self.recent and self.recent[0] < now - 60:
                self.recent.popleft()
            if len(self.recent) >= self.r["max_auto_bans_per_minute"]:
                self._w("refused", action=action, target=ip, ref=ref, reason="超過每分鐘自動封鎖上限，只記錄")
                return False
            self.recent.append(now)
        secs = self.r["temp_ban_seconds" if action == "temp_ban" else "rate_limit_seconds"]
        # 偵測紀錄已先寫入，這裡直接執行以縮短封鎖延遲
        try:
            (self.fw.ban if action == "temp_ban" else self.fw.slow)(ip, secs)
        except Exception as e:
            self._w("failed", action=action, target=ip, ref=ref, error=str(e)[:300])
            return False
        self._w("executed", action=action, target=ip, ref=ref, mode=self.mode, by="auto", at=now, until=now + secs)
        if action == "temp_ban":
            h = [t for t in self.history.get(ip, []) if t >= now - self.r["repeat_window_seconds"]]
            if len(h) >= self.r["repeat_bans_for_perm"]:
                self.request("perm_ban", ip, f"同一來源在 {self.r['repeat_window_seconds']} 秒內被暫時封鎖 {len(h)} 次", ref)
        return True

    # ---------- 審批 ----------
    def request(self, action, target, reason, ref=None, evidence=None, by="detector"):
        if action not in HIGH_RISK:
            raise Refused("不是需要審批的動作")
        try:
            t = self.check(action, target)
        except Refused as e:
            self._w("refused", action=action, target=str(target), ref=ref, reason=str(e))
            return None
        if t in self.perms or (action == "cut_egress" and t in self.cuts) or (action == "lock_account" and t in self.locks):
            return None
        for p in self.pending.values():
            if p["action"] == action and p["target"] == t:
                return p["id"]
        if len(self.pending) >= self.r["max_pending"]:
            self._w("refused", action=action, target=t, ref=ref, reason="待審佇列已滿")
            return None
        rid = secrets.token_hex(3)
        shown = t.split("@")[0] if action == "kill_process" else t
        self._w("requested", id=rid, action=action, target=t, reason=safe_display(reason), ref=ref, by=by,
                evidence=evidence or {}, phrase=f"批准 {rid} {shown}", expires=self.clock() + self.r["approval_timeout_seconds"])
        return rid

    def expire(self):
        now = self.clock()
        for rid, p in list(self.pending.items()):
            if p["expires"] <= now:
                self._w("expired", id=rid, action=p["action"], target=p["target"])
        self.inflight = {k: v for k, v in self.inflight.items() if v and v[-1] > now - 10}
        for m in (self.bans, self.slows, self.holds, self.guards):
            for ip in [i for i, u in m.items() if u <= now]:
                del m[ip]

    def decide(self, rid, approve, phrase="", by="root"):
        self.expire()
        p = self.pending.get(rid)
        if not p:
            return {"ok": False, "msg": "沒有這筆待審請求（可能已處理或逾時）"}
        base = {"id": rid, "action": p["action"], "target": p["target"], "by": by}
        if not approve:
            self._w("denied", **base, reason="人工拒絕")
            return {"ok": True, "msg": "已拒絕，不執行"}
        if not confirm_matches(phrase, p["phrase"]):
            self._w("denied", **base, reason="確認字串不符，視同拒絕")
            return {"ok": False, "msg": "確認字串不符，已視同拒絕"}
        self._w("approved", **base)
        a, t = p["action"], p["target"]
        extra = {}
        try:
            self.check(a, t)
            live = self.mode == "enforce"
            if a in ("perm_ban", "block_subnet"):
                self.fw.perm(t)
            elif a == "cut_egress":
                extra["uid"] = self.host.uid(t); self.fw.cut(extra["uid"])
            elif a == "kill_process" and live:
                pid, start = map(int, t.split("@")); self.host.kill(pid, start)
            elif a == "lock_account" and live:
                extra["prev_expiry"] = self.host.expiry(t); self.host.lock(t)
        except Exception as e:
            self._w("failed", **base, error=str(e)[:300])
            return {"ok": False, "msg": f"已批准但未執行：{e}"}
        self._w("executed", **base, ref=p["ref"], mode=self.mode, at=self.clock(), **extra)
        return {"ok": True, "msg": f"已執行 {a} {t}" if live else f"監看模式：只記錄，未實際執行 {a} {t}"}

    def release(self, target, by="root"):
        """解除處置。恢復原狀屬低風險，管理者可直接做，但仍記錄。"""
        done = []
        if target in self.guards and target not in self.locks:
            done.append("guard_account"); key = target
        elif target in self.holds:
            done.append("hold"); key = target; self.on_forget(key)
        elif target in self.cuts:
            self.fw.uncut(self.cuts[target]); done.append("cut_egress"); key = target
        elif target in self.locks:
            if self.mode == "enforce":
                self.host.unlock(target, self.locks[target])
            done.append("lock_account"); key = target
        else:
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                return {"ok": False, "msg": "看不懂的目標"}
            key = str(net)
            if key in self.perms:
                self.fw.remove("perm", key); done.append(self.perms[key])
                self._w("released", target=key, what=done[:], mode=self.mode, by=by)
                done = []
                found = True
            else:
                found = False
            key = str(net.network_address)
            if net.num_addresses == 1:
                for m, k in ((self.bans, "ban"), (self.slows, "slow")):
                    if key in m:
                        self.fw.remove(k, key); done.append(k)
                self.on_forget(key)
            if not done:
                return {"ok": True, "msg": f"已解除 {net}"} if found else {"ok": False, "msg": "這個目標目前沒有處置"}
        self._w("released", target=key, what=done, mode=self.mode, by=by)
        return {"ok": True, "msg": f"已解除 {key}（{', '.join(done)}）"}
