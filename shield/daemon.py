"""常駐程式：收集事件 → 偵測 → 閘門。單一執行緒處理，CLI 透過 root 專用 socket 下指令。"""
import grp, json, os, queue, signal, socket, struct, sys, threading, time
from . import VERSION, collect, config, integrity
from .auditlog import AuditLog, LogError
from .detect import Detector
from .firewall import Nft, NullFirewall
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
        self.gate = Gate(self.cfg, self.log, self.nft if mode == "enforce" else NullFirewall(), host, mode=mode)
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
            self.active.append("hook:socket")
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

    def _hook_conn(self, c):
        line = _readline(c, 4096)
        r = collect.parse_hook(line)
        op = json.loads(line).get("op") if r else None
        if op in ("check", "report"):
            box = queue.Queue(1)
            self.q.put(("login", op, r, box))
            try:
                c.sendall((json.dumps(box.get(timeout=5)) + "\n").encode())
            except queue.Empty:
                pass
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

    def command(self, req):
        g, cmd, by = self.gate, req.get("cmd"), str(req.get("by", "root"))[:64]
        g.expire()
        if cmd == "status":
            return {"ok": True, "version": VERSION, "mode": g.mode, "uptime": int(time.time() - self.started),
                    "sources": self.active, "events": self.counts, "integrity_errors": self.integrity,
                    "bans": g.bans, "login_holds": g.holds, "guarded_accounts": g.guards, "rate_limited": g.slows, "permanent": g.perms, "egress_cut": list(g.cuts),
                    "locked": list(g.locks), "pending": list(g.pending.values()), "log_rows": len(self.log.rows())}
        if cmd == "approve":
            if self.integrity:
                return {"ok": False, "msg": "規則文件或程式碼雜湊不符，拒絕審批"}
            return g.decide(req.get("id"), True, req.get("phrase", ""), by)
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
                rid = g.request(a, t, str(req.get("reason") or "管理者手動提出"), by=by)
            except Refused as e:
                return {"ok": False, "msg": str(e)}
            return {"ok": bool(rid), "msg": rid or "未建立（已在處置中或佇列已滿）"}
        return {"ok": False, "msg": "未知指令"}

    def dispatch(self, ev):
        kind = ev[0]
        if kind == "login":
            _, op, (ip, user, ok, svc), box = ev
            if op == "check":
                allow, why = self.gate.login_check(ip, user)
                if not allow:
                    self.counts["login_denied"] = self.counts.get("login_denied", 0) + 1
                box.put({"allow": allow, "reason": why})
            else:
                self.counts["auth"] = self.counts.get("auth", 0) + 1
                if ok and ip in self.gate.known.get(user[:128], ()):
                    ds = []        # 這個來源以前就成功登入過此帳號，不因別人的攻擊而受罰
                else:
                    ds = self.det.auth(time.time(), ip, user, ok, svc, sync=True)
                self.gate.login_done(ip, user, ok, bool(ds))
                for d in ds:
                    self.gate.handle(d)
                box.put({"ok": True})
            return
        if kind == "ctl":
            try:
                ev[2].put(self.command(ev[1]))
            except LogError:
                raise
            except Exception as e:
                ev[2].put({"ok": False, "msg": f"錯誤：{e}"})
            return
        self.counts[kind] = self.counts.get(kind, 0) + 1
        for d in getattr(self.det, kind)(*ev[1:]):
            self.gate.handle(d)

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
                if self.procs:
                    self.procs.poll()
                if self.observe:
                    for dst, port, uid in self.nft.observed():
                        u = self.uids.get(uid) or (uid if uid in self.uids.values() else None)
                        if u:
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
        if self.journal:
            self.journal.stop()
        # 停止時刻意保留 nft 規則：暫時封鎖會自己到期，已批准的處置在重啟後由紀錄重建
        self.log.write("stopped")


def main():
    try:
        Daemon(Paths()).run()
    except (LogError, config.ConfigError, PermissionError) as e:
        print(f"agent-shield 停止：{e}", file=sys.stderr)
        sys.exit(78)
