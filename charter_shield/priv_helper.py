"""最小特權輔助程序（v0.7.0）：將 nftables 與特權主機動作與主 daemon 分離。

輔助程序以 root 執行，僅監聽 /run/charter-shield/priv.sock（mode 0660），
以 SO_PEERCRED 核對對端 UID，只接受白名單內且參數經過驗證的動作。
"""
import grp, json, os, pwd, signal, socket, stat, struct, subprocess, sys, threading
from . import config, firewall
from .util import clean_str

ALLOWED_OPS = frozenset({
    "ping", "nft_exists", "nft_setup", "nft_teardown", "nft_ban", "nft_slow", "nft_perm",
    "nft_remove", "nft_cut", "nft_uncut", "nft_seen",
    "egress_exists", "egress_apply", "egress_clear",
    "kill_pidfd", "lock_account", "unlock_account", "ssh_keys_only",
})


def _peer_uid(conn):
    _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return uid


def _allowed_uids(service_user):
    uids = {0}
    if service_user:
        try:
            uids.add(pwd.getpwnam(service_user).pw_uid)
        except KeyError:
            pass
    return uids


class PrivHelperServer:
    def __init__(self, sock_path, cfg, service_user="charter-shield", service_group="charter-shield"):
        self.sock_path = str(sock_path)
        self.cfg = cfg
        self.fw = firewall.Nft(cfg)
        self.eg = firewall.Egress(cfg)
        self.uids = _allowed_uids(service_user)
        self.service_group = service_group
        self.stop_ev = threading.Event()
        self._sock = None

    def handle(self, req):
        if not isinstance(req, dict):
            return {"ok": False, "msg": "請求格式錯誤"}
        op = req.get("op")
        if op not in ALLOWED_OPS:
            return {"ok": False, "msg": f"不允許的特權動作：{op}"}
        try:
            if op == "ping":
                return {"ok": True, "uid": os.geteuid()}
            if op == "nft_exists":
                return {"ok": True, "res": self.fw.exists()}
            if op == "nft_setup":
                self.fw.setup([int(u) for u in req.get("observe_uids", [])], enforce=bool(req.get("enforce", True)))
                return {"ok": True}
            if op == "nft_teardown":
                self.fw.teardown()
                return {"ok": True}
            if op == "nft_ban":
                self.fw.ban(str(req["target"]), int(req["secs"]))
                return {"ok": True}
            if op == "nft_slow":
                self.fw.slow(str(req["target"]), int(req["secs"]))
                return {"ok": True}
            if op == "nft_perm":
                self.fw.perm(str(req["net"]))
                return {"ok": True}
            if op == "nft_remove":
                return {"ok": True, "res": self.fw.remove(str(req["kind"]), str(req["target"]))}
            if op == "nft_cut":
                self.fw.cut(int(req["uid"]))
                return {"ok": True}
            if op == "nft_uncut":
                self.fw.uncut(int(req["uid"]))
                return {"ok": True}
            if op == "nft_seen":
                return {"ok": True, "res": self.fw.seen()}
            if op == "egress_exists":
                return {"ok": True, "res": self.eg.exists()}
            if op == "egress_apply":
                self.eg.apply(req["policies"], req["resolved"], req.get("extra_ports", ()))
                return {"ok": True}
            if op == "egress_clear":
                self.eg.clear()
                return {"ok": True}
            if op == "kill_pidfd":
                pid = int(req["pid"])
                if pid <= 1:
                    return {"ok": False, "msg": "拒絕終止系統程序"}
                fd = os.pidfd_open(pid)
                try:
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
                finally:
                    os.close(fd)
                return {"ok": True}
            if op == "lock_account":
                user = str(req["user"])
                if user in ("root",) or user in self.cfg.get("protected_accounts", []):
                    return {"ok": False, "msg": "拒絕鎖定受保護帳號"}
                from .gate import Host
                Host()._set_expiry(user, "1")
                return {"ok": True, "msg": "locked"}
            if op == "unlock_account":
                user = str(req["user"])
                exp = str(req.get("expiry", ""))
                if exp and not (exp.isascii() and exp.isdigit()):
                    return {"ok": False, "msg": "到期日格式不合法"}
                from .gate import Host
                Host()._set_expiry(user, "" if (not exp or exp == "-1") else exp)
                return {"ok": True, "msg": "unlocked"}
            if op == "ssh_keys_only":
                ok, msg = apply_ssh_keys_only()
                return {"ok": ok, "msg": msg}
        except Exception as e:
            return {"ok": False, "msg": clean_str(str(e))[:300]}
        return {"ok": False, "msg": "未知動作"}

    def _serve_conn(self, conn):
        try:
            conn.settimeout(10)
            uid = _peer_uid(conn)
            if uid not in self.uids:
                conn.sendall(b'{"ok":false,"msg":"unauthorized uid"}\n')
                return
            buf = b""
            while b"\n" not in buf and len(buf) < 65536:
                ch = conn.recv(4096)
                if not ch:
                    break
                buf += ch
            line = buf.split(b"\n", 1)[0]
            if not line:
                return
            req = json.loads(line.decode("utf-8", "replace"))
            resp = self.handle(req)
            conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
        except Exception:
            try:
                conn.sendall(b'{"ok":false,"msg":"helper error"}\n')
            except OSError:
                pass
        finally:
            conn.close()

    def serve(self):
        d = os.path.dirname(self.sock_path)
        os.makedirs(d, mode=0o755, exist_ok=True)
        if os.path.lexists(self.sock_path):
            os.unlink(self.sock_path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(self.sock_path)
        os.chmod(self.sock_path, 0o660)
        if self.service_group:
            try:
                os.chown(self.sock_path, 0, grp.getgrnam(self.service_group).gr_gid)
            except (KeyError, PermissionError):
                pass
        s.listen(32)
        s.settimeout(1.0)
        self._sock = s
        while not self.stop_ev.is_set():
            try:
                c, _ = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve_conn, args=(c,), daemon=True).start()
        s.close()


class PrivClient:
    """透過 priv.sock 呼叫最小特權輔助程序，實作與 Nft 相同的介面。"""
    def __init__(self, sock_path, timeout=20):
        self.sock_path = str(sock_path)
        self.timeout = timeout

    def call(self, op, **kwargs):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.sock_path)
            payload = (json.dumps({"op": op, **kwargs}, ensure_ascii=False) + "\n").encode("utf-8")
            s.sendall(payload)
            buf = b""
            while b"\n" not in buf and len(buf) < 1 << 20:
                ch = s.recv(4096)
                if not ch:
                    break
                buf += ch
            r = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
        finally:
            s.close()
        if not r.get("ok"):
            raise RuntimeError(r.get("msg", "特權輔助程序呼叫失敗"))
        return r.get("res")

    def ping(self): return self.call("ping")
    def exists(self): return bool(self.call("nft_exists"))
    def setup(self, observe_uids, enforce=True): self.call("nft_setup", observe_uids=list(observe_uids), enforce=bool(enforce))
    def teardown(self): self.call("nft_teardown")
    def ban(self, ip, secs): self.call("nft_ban", target=ip, secs=int(secs))
    def slow(self, ip, secs): self.call("nft_slow", target=ip, secs=int(secs))
    def perm(self, net): self.call("nft_perm", net=net)
    def remove(self, kind, x): return bool(self.call("nft_remove", kind=kind, target=x))
    def cut(self, uid): self.call("nft_cut", uid=int(uid))
    def uncut(self, uid): self.call("nft_uncut", uid=int(uid))
    def seen(self): return self.call("nft_seen")


def check_ssh_keys_prereq(admin_users=None, root="/"):
    """檢查至少有一位管理者具備有效且權限安全的 authorized_keys，避免把自己鎖在門外。"""
    checked = []
    if admin_users is None:
        admin_users = ["root"]
        for gname in ("sudo", "wheel"):
            try:
                admin_users.extend(grp.getgrnam(gname).gr_mem)
            except KeyError:
                pass
    seen = []
    for u in admin_users:
        if u not in seen:
            seen.append(u)
    found = []
    for u in seen:
        try:
            pw = pwd.getpwnam(u)
        except KeyError:
            continue
        ak = os.path.join(root.rstrip("/") or "", pw.pw_dir.lstrip("/"), ".ssh", "authorized_keys") if root != "/" else os.path.join(pw.pw_dir, ".ssh", "authorized_keys")
        if not os.path.isfile(ak) or os.path.islink(ak):
            continue
        st = os.lstat(ak)
        if st.st_mode & 0o022:
            checked.append(f"{u}: {ak} 權限過寬")
            continue
        try:
            with open(ak, encoding="utf-8", errors="ignore") as f:
                lines = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]
        except OSError:
            continue
        valid = [l for l in lines if any(l.startswith(k) for k in ("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"))]
        if valid:
            found.append((u, ak, len(valid)))
    if not found:
        return False, "找不到任何具備有效公鑰的管理者 authorized_keys（拒絕關閉密碼登入，以免把管理者鎖在門外）" + (f"；詳情：{'; '.join(checked)}" if checked else "")
    return True, f"已確認管理者公鑰：{', '.join(f'{u}({n}把)' for u, _, n in found)}"


def apply_ssh_keys_only(conf_dir="/etc/ssh/sshd_config.d", test_cmd=("sshd", "-t"), reload_cmd=("systemctl", "reload", "ssh")):
    """寫入只允許金鑰登入的 sshd drop-in 設定並驗證；sshd -t 失敗時自動回滾。"""
    os.makedirs(conf_dir, mode=0o755, exist_ok=True)
    dropin = os.path.join(conf_dir, "99-charter-shield-keys-only.conf")
    content = (
        "# Managed by Charter Shield (charter-shield harden --ssh-keys-only)\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "ChallengeResponseAuthentication no\n"
        "PubkeyAuthentication yes\n"
    )
    old = open(dropin, encoding="utf-8").read() if os.path.isfile(dropin) else None
    tmp = dropin + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd, content.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, dropin)
    if test_cmd:
        p = subprocess.run(list(test_cmd), capture_output=True, text=True, timeout=15)
        if p.returncode != 0:
            if old is None:
                os.unlink(dropin)
            else:
                with open(dropin, "w", encoding="utf-8") as f:
                    f.write(old)
            return False, f"sshd -t 驗證失敗，已回滾：{p.stderr.strip()[:200]}"
    if reload_cmd:
        for cmd in (list(reload_cmd), ["systemctl", "reload", "sshd"]):
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if p.returncode == 0:
                return True, f"已寫入 {dropin} 並重新載入 sshd"
        return True, f"已寫入 {dropin}（sshd -t 通過，請手動重新載入 sshd）"
    return True, f"已寫入 {dropin}"
