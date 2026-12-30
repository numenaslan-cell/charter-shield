"""處置閘門：低風險自動、高風險人工批准。所有狀態都能從 HMAC 紀錄重建。"""
import functools, grp, hashlib, ipaddress, json, os, pwd, re, secrets, shutil, signal, stat, subprocess, time
from collections import deque
from . import lights as L6
from .config import AUTO_ACTIONS, HIGH_RISK, MAX_TEMP_BAN
from .firewall import NullFirewall
from .policy import Policy
from .util import cap, confirm_matches, confirm_text, in_nets, norm_ip, safe_display, write_all, subject_key

_net = functools.lru_cache(maxsize=4096)(ipaddress.ip_network)
MAX_QUARANTINE = 64 << 20

PROTECTED_PROCS = {"systemd", "init", "sshd", "sshd-session", "sshd-auth", "auditd", "dbus-daemon", "systemd-journal"}


def is_domain(s):
    return bool(re.fullmatch(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]", str(s).lower()))


class Refused(Exception):
    pass


def proc_start(pid):
    try:
        with open(f"/proc/{pid}/stat", errors="replace") as f:
            return int(f.read().rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def proc_comm(pid):
    try:
        with open(f"/proc/{pid}/comm", errors="replace") as f:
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

    def _set_expiry(self, user, value):
        """只改 /etc/shadow 既有檔案中該帳號的到期欄位，不在 /etc 建立暫存檔。

        usermod 會在 /etc 建立 PID 鎖檔與 shadow+ 暫存檔再 rename，必須讓整個 /etc 目錄可寫。
        為維持 ProtectSystem=strict 且不開放整棵 /etc，改為對既有 /etc/shadow 原地改寫（同一 inode）。
        """
        if not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", user or ""):
            raise Refused("帳號名稱不合法")
        if value != "" and not re.fullmatch(r"-?[0-9]{1,10}", str(value)):
            raise Refused("到期日格式不合法")
        import fcntl
        fd = os.open("/etc/shadow", os.O_RDWR | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise Refused("/etc/shadow 不是一般檔案")
            data = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                data += chunk
            lines = data.decode("utf-8", "surrogateescape").splitlines(keepends=True)
            found = False
            out = []
            for line in lines:
                raw = line[:-1] if line.endswith("\n") else line
                nl = "\n" if line.endswith("\n") else ""
                parts = raw.split(":")
                if parts and parts[0] == user:
                    if len(parts) < 8:
                        raise Refused("shadow 欄位不足")
                    parts[7] = str(value)
                    out.append(":".join(parts) + nl)
                    found = True
                else:
                    out.append(line)
            if not found:
                raise Refused("找不到帳號")
            payload = "".join(out).encode("utf-8", "surrogateescape")
            os.lseek(fd, 0, os.SEEK_SET)
            written = 0
            while written < len(payload):
                written += os.write(fd, payload[written:])
            if len(payload) < len(data):
                os.ftruncate(fd, len(payload))
            os.fsync(fd)
        finally:
            os.close(fd)

    def lock(self, user):
        # 帳號到期（-e 1）連金鑰登入一起擋；單用 usermod -L 擋不住金鑰
        self._set_expiry(user, "1")

    def unlock(self, user, prev):
        if prev and not re.fullmatch(r"-?[0-9]{1,10}", prev):
            raise Refused("到期日格式不合法")
        # usermod -e -1 會清掉到期日；原地改寫以空欄位表示相同意思
        self._set_expiry(user, "" if (not prev or prev == "-1") else prev)

    def kill_sessions(self, ip):
        """只結束來自該來源、已登入的 sshd 連線程序。"""
        out = subprocess.run(["ss", "-Htnp", "state", "established"], capture_output=True, text=True, errors="replace", timeout=15).stdout
        n = 0
        for line in out.splitlines():
            p = line.split(None, 4)
            if len(p) < 5:
                continue
            try:
                if norm_ip(p[3].rsplit(":", 1)[0].strip("[]").split("%")[0]) != ip:
                    continue
            except ValueError:
                continue
            pids = [int(x) for x in re.findall(r'"sshd(?:-session)?",pid=(\d+)', p[4])]
            starts = {x: proc_start(x) for x in pids}
            kids, ppid = {}, {}
            for x in os.listdir("/proc"):
                if x.isdigit():
                    try:
                        with open(f"/proc/{x}/stat", errors="replace") as f:
                            fl = f.read().rsplit(")", 1)[1].split()
                        ppid[int(x)] = int(fl[1]); starts.setdefault(int(x), int(fl[19]))
                        kids.setdefault(int(fl[1]), []).append(int(x))
                    except (OSError, IndexError, ValueError):
                        pass
            # 只認父程序也是 sshd 的連線程序，且排除監聽中的主程序
            roots = [x for x in pids if ppid.get(x) not in pids and proc_comm(ppid.get(x, 0)).startswith("sshd")]
            if not roots:
                continue
            tree, todo = [], roots[:1]
            while todo:                      # 連同該連線底下的子程序一起結束
                x = todo.pop()
                if x not in tree:
                    tree.append(x); todo += kids.get(x, [])
            for x in tree:
                try:
                    if x > 1 and x != os.getpid() and starts.get(x) is not None:
                        self.kill(x, starts[x])
                except (OSError, Refused):
                    pass
            n += 1
        return n

    def quarantine(self, path, roots, dest):
        """逐層以 O_NOFOLLOW 開啟目錄，全程用 fd 操作，避免檢查後被換成符號連結。"""
        real = os.path.abspath(path)
        if real != path or "\0" in path:
            raise Refused("檔案不在網站目錄內或經過符號連結")
        root = next((r for r in (os.path.abspath(r) for r in roots) if real.startswith(r.rstrip("/") + "/")), None)
        if root is None or os.path.realpath(root) != root:
            raise Refused("檔案不在網站目錄內或經過符號連結")
        *dirs, name = real[len(root):].strip("/").split("/")
        dflags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        dfd = fd = None
        try:
            try:
                dfd = os.open(root, dflags)
                for part in dirs:
                    nxt = os.open(part, dflags, dir_fd=dfd)
                    os.close(dfd); dfd = nxt
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    raise Refused("檔案不在網站目錄內或經過符號連結")
                if not stat.S_ISREG(st.st_mode):
                    raise Refused("不是一般檔案")
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            except OSError as e:
                if e.errno in (40, 20):
                    raise Refused("檔案不在網站目錄內或經過符號連結")
                raise
            st2 = os.fstat(fd)
            if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISREG(st2.st_mode):
                raise Refused("檔案在檢查後被替換")
            if st2.st_size > MAX_QUARANTINE:
                raise Refused("檔案過大，請人工處理")
            os.makedirs(dest, mode=0o700, exist_ok=True)
            tag = hashlib.sha256(real.encode("utf-8", "surrogateescape")).hexdigest()[:12] + "-" + secrets.token_hex(2)
            to = os.path.join(dest, tag + "-" + re.sub(r"[^\w.-]", "_", name)[-100:])
            # 複製內容而非搬移：不會改到硬連結指向的其他檔案權限
            out = os.open(to, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                left = MAX_QUARANTINE
                while left > 0:
                    b = os.read(fd, 1 << 20)
                    if not b:
                        break
                    write_all(out, b); left -= len(b)
                os.fchmod(out, 0o400); os.fsync(out)
            finally:
                os.close(out)
            st3 = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if (st3.st_dev, st3.st_ino) != (st.st_dev, st.st_ino):
                raise Refused("檔案在檢查後被替換")
            os.unlink(name, dir_fd=dfd)
            return to
        finally:
            for x in (fd, dfd):
                if x is not None:
                    os.close(x)

    def local_ips(self):
        out = subprocess.run(["ip", "-o", "addr"], capture_output=True, text=True, timeout=15).stdout
        return [m.split("/")[0] for m in re.findall(r"inet6? (\S+)", out)]


class Gate:
    def __init__(self, cfg, log, fw, host=None, clock=time.time, mode=None, egress=None, replay_only_egress=False, proxy=None, cf_api=None):
        self.only_egress = replay_only_egress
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
        self.lights = L6.Lights()
        self.lc = cfg["lights"]
        self.egress = egress if egress is not None else NullFirewall()
        self.pol = {}            # account -> {"uid":.., "allow": set}
        self.links = {}          # src -> {"accounts":set,"files":set,"procs":set}
        self.revoked = []
        self.blocked_at = {}
        self.known_dirty = False
        self.policy = Policy(self)
        self.devices = {}        # dev hash -> user
        self.basis = {}          # (src,item) -> basis
        self.recent = deque()
        self.req_recent = deque()
        self.open = {}           # 已批准但還沒有結果的請求
        self.proxy = proxy
        self.cf_api = cf_api
        self.proxied = {}        # 曾透過受信任代理連入的真實用戶端 IP -> ts
        self.cf_rules = {}       # ip -> Cloudflare access rule id
        self.on_forget = lambda ip: None
        self._replay()

    def mark_proxied(self, ip):
        cap(self.proxied, 50000)
        self.proxied[ip] = self.clock()

    def is_proxied(self, ip):
        t = self.proxied.get(ip, 0)
        return bool(t and abs(self.clock() - t) <= 86400)

    def _use_proxy_layer(self, ip):
        if not (self.proxy and self.proxy.enabled):
            return False
        return self.proxy.enforce_at == "hook" or self.is_proxied(ip)

    # ---------- 狀態重建 ----------
    def _apply(self, row):
        e, d = row["event"], row["data"]
        self.lights.apply(row)
        if e in ("executed", "failed", "interrupted") and d.get("id"):
            self.open.pop(d["id"], None)
        if e == "linked":
            self.links.setdefault(d["src"], {"accounts": set(), "files": set(), "procs": set()})[d["kind"]].add(d["item"])
            self.basis[(d["src"], d["item"])] = d.get("basis", "inferred")
        elif e == "forgotten":
            self.links.pop(d["subject"], None)
        elif e == "executed" and d["action"].startswith("egress_") and d.get("mode") == "enforce":
            a, t = d["action"], d["target"]
            if a == "egress_on":
                self.pol[t] = {"uid": d["uid"], "allow": set()}
            elif a == "egress_enable":
                self.pol[t] = {"uid": d["uid"], "allow": set(d.get("allow", []))}
            elif a == "egress_off":
                self.pol.pop(t, None)
            else:
                u, net = t.split(",", 1)
                if u in self.pol:
                    (self.pol[u]["allow"].add if a == "egress_allow" else self.pol[u]["allow"].discard)(net)
        elif e == "executed" and d["action"] == "purge" and d.get("mode") == "enforce":
            self.revoked.append({"src": d["target"], "accounts": d.get("accounts", []), "at": d["at"]})
        elif e == "requested":
            self.pending[d["id"]] = dict(d)
        elif e == "coalesced":
            p = self.pending.get(d["id"])
            if p is not None:
                p["count"] = d.get("count", p.get("count", 1) + 1)
                p["targets"] = list(d.get("targets", p.get("targets", [p["target"]])))
        elif e in ("approved", "denied", "expired"):
            self.pending.pop(d["id"], None)
            if e == "approved":
                self.open[d["id"]] = d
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
        if self.only_egress:
            if self.pol:
                self.egress.apply(self._polmap(), **({"fresh": False} if hasattr(self.egress, "expand") else {}))
            return
        now = self.clock()
        for rid, d in list(self.open.items()):
            self._w("interrupted", id=rid, action=d["action"], target=d["target"], reason="上次在執行途中中斷，結果不明，請人工確認")
        for m, fn in ((self.bans, self.fw.ban), (self.slows, self.fw.slow)):
            for ip, until in list(m.items()):
                if until - now < 1 or self._shielded(ip):
                    del m[ip]
                    continue
                until = m[ip] = min(until, now + MAX_TEMP_BAN)   # 時鐘倒退也不超過上限
                if not (m is self.bans and (self.cfg["shielding"]["shared"]["hook_only"] or (self.proxy and self.proxy.enabled and self.proxy.enforce_at == "hook"))):
                    fn(ip, until - now)
        for m in (self.holds, self.guards):
            for k in m:
                m[k] = min(m[k], now + MAX_TEMP_BAN)
        for net in list(self.perms):
            if self._overlaps(ipaddress.ip_network(net)):
                del self.perms[net]
                self._w("released", target=net, mode=self.mode, by="system", reason="與目前的管理者白名單重疊")
            else:
                try:
                    self.fw.perm(net)
                except RuntimeError as e:     # 舊紀錄中重疊的網段不應讓常駐程式起不來
                    if not any(o != net and ipaddress.ip_network(o).version == ipaddress.ip_network(net).version and ipaddress.ip_network(o).overlaps(ipaddress.ip_network(net)) for o in self.perms):
                        raise
                    self._w("failed", action=self.perms[net], target=net, error=str(e)[:300])
        for u, uid in self.cuts.items():
            self.fw.cut(uid)
        if self.mode == "enforce" and self.pol:
            self.egress.apply(self._polmap())

    def _polmap(self, pol=None):
        return {p["uid"]: set(p["allow"]) for p in (self.pol if pol is None else pol).values()}

    # ---------- 安全檢查 ----------
    def _shielded(self, ip):
        if isinstance(ip, str) and ip.startswith(("proc:", "local:")):
            return False       # 硬體防線的本機程序主體，不是位址
        if "/" in str(ip):
            net = ipaddress.ip_network(ip, strict=False)
            return self._overlaps(net) or net.is_loopback or net.is_unspecified or net.is_multicast
        a = ipaddress.ip_address(ip)
        return in_nets(ip, self.allow) or a.is_loopback or a.is_unspecified or a.is_multicast or ip in self.local

    def _overlaps(self, net):
        return any(n.version == net.version and n.overlaps(net) for n in self.allow) or \
            any(ipaddress.ip_address(i).version == net.version and ipaddress.ip_address(i) in net for i in self.local | {"127.0.0.1", "::1"})

    def check(self, action, target):
        """回傳正規化後的目標；不安全就丟 Refused。提出時與批准時各查一次。"""
        try:
            if action == "ssh_keys_only":
                if str(target) != "sshd":
                    raise Refused("ssh_keys_only 的目標只能是 sshd")
                return "sshd"
            if action in ("temp_ban", "rate_limit", "perm_ban", "hold"):
                v6p = int(self.r.get("ipv6_prefix", 64))
                if "/" in str(target):
                    n1 = ipaddress.ip_network(str(target), strict=False)
                    if "%" in str(target) or (n1.version == 6 and n1.network_address.ipv4_mapped):
                        raise Refused("不接受帶介面範圍或映射位址")
                    if n1.version == 4:
                        if n1.num_addresses != 1:
                            raise Refused("封鎖單一 IPv4 不接受網段，請使用 block_subnet")
                        ip = norm_ip(str(n1.network_address))
                    else:
                        if n1.prefixlen < min(v6p, self.r["min_subnet_prefix_v6"]):
                            raise Refused(f"IPv6 網段過大（最小 /{min(v6p, self.r['min_subnet_prefix_v6'])}）")
                        if self._overlaps(n1):
                            raise Refused("目標在管理者白名單內，或是本機位址")
                        if self.proxy and self.proxy.enabled and self.proxy.overlaps_trusted(n1):
                            raise Refused("目標屬於受信任代理或 CDN 網段，禁止於防火牆封鎖")
                        if action == "perm_ban":
                            if any(_net(o) != n1 and _net(o).version == n1.version and _net(o).overlaps(n1) for o in self.perms):
                                raise Refused("已被永久封鎖的網段涵蓋")
                        return str(n1)
                else:
                    ip = norm_ip(target)
                if self._shielded(ip):
                    raise Refused("目標在管理者白名單內，或是本機位址")
                if self.proxy and self.proxy.enabled and self.proxy.is_trusted(ip):
                    raise Refused("目標屬於受信任代理或 CDN 網段，禁止於防火牆封鎖")
                addr = ipaddress.ip_address(ip)
                if addr.version == 6 and 16 <= v6p < 128:
                    net6 = ipaddress.ip_network(f"{ip}/{v6p}", strict=False)
                    if self._overlaps(net6):
                        raise Refused("目標網段涵蓋管理者白名單或本機位址")
                    if self.proxy and self.proxy.enabled and self.proxy.overlaps_trusted(net6):
                        raise Refused("目標網段涵蓋受信任代理或 CDN 網段")
                    if action == "perm_ban":
                        if any(_net(o) != net6 and _net(o).version == net6.version and _net(o).overlaps(net6) for o in self.perms):
                            raise Refused("已被永久封鎖的網段涵蓋")
                    return str(net6)
                if action == "perm_ban":
                    one = ipaddress.ip_network(ip)
                    if any(_net(o) != one and _net(o).version == one.version and _net(o).overlaps(one) for o in self.perms):
                        raise Refused("已被永久封鎖的網段涵蓋")
                    return str(one)
                return ip
            if action == "block_subnet":
                net = ipaddress.ip_network(target, strict=False)
                if "%" in str(target) or (net.version == 6 and net.network_address.ipv4_mapped):
                    raise Refused("請改用 IPv4 網段或不帶介面範圍的位址")
                lim = self.r["min_subnet_prefix_v4" if net.version == 4 else "min_subnet_prefix_v6"]
                if net.prefixlen < lim:
                    raise Refused(f"網段太大（最大 /{lim}）")
                if self._overlaps(net):
                    raise Refused("網段涵蓋管理者白名單或本機位址")
                if self.proxy and self.proxy.enabled and self.proxy.overlaps_trusted(net):
                    raise Refused("網段涵蓋受信任代理或 CDN 網段")
                if any(_net(o) != net and _net(o).version == net.version and _net(o).overlaps(net) for o in self.perms):
                    raise Refused("與既有的永久封鎖重疊，請先解除")
                return str(net)
            if action == "kill_process":
                m = re.fullmatch(r"([0-9]{1,10})@([0-9]{1,20})", str(target))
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
            if action == "review_hardware":
                if not re.fullmatch(r"[\w./:@+-]{1,200}", str(target)):
                    raise Refused("目標格式不合法")
                return str(target)
            if action == "purge":
                ip = norm_ip(target)
                if self._shielded(ip):
                    raise Refused("目標在管理者白名單內，或是本機位址")
                return ip
            if action in ("egress_allow", "egress_deny"):
                u, _, net = str(target).partition(",")
                if u in self.pol and is_domain(net):
                    net = net.lower()
                    if (net in self.pol[u]["allow"]) == (action == "egress_allow"):
                        raise Refused("清單已是這個狀態")
                    return f"{u},{net}"
                if "%" in net:
                    raise Refused("不接受帶介面範圍的位址")
                net = ipaddress.ip_network(net, strict=True)
                if u not in self.pol:
                    raise Refused("該帳號尚未啟用連外管制")
                if net.prefixlen < (8 if net.version == 4 else 16):
                    raise Refused("允許的網段太大")
                if (str(net) in self.pol[u]["allow"]) == (action == "egress_allow"):
                    raise Refused("清單已是這個狀態")
                return f"{u},{net}"
            if action in ("egress_on", "egress_off", "egress_enable"):
                if (target in self.pol) == (action != "egress_off"):
                    raise Refused("連外管制已是這個狀態")
                self.check("cut_egress", target)
                return target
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
        except (ValueError, TypeError, OverflowError):
            raise Refused("目標格式不合法")
        raise Refused("未知的動作")

    # ---------- 偵測進來 ----------
    def handle_all(self, dets):
        dets = [d for d in dets if not self.flooded(d)]
        if not dets:
            return
        best = L6.pick(dets) if self.lc["enabled"] else {}
        prior = {s: len(self.lights.active(s)) for s in best}
        refs = {}
        for d in dets:
            refs[id(d)] = self.handle(d, prior.get(d["src"], 0))
        for s, d in best.items():
            self.violate(s, d, refs[id(d)])
        if self.lc["enabled"]:
            for d in dets:
                if d["rule"] == "success_after_attack" and d["evidence"].get("user") and not self._shielded(d["src"]):
                    self.link(d["src"], "accounts", d["evidence"]["user"], "recorded:login")
                u = d["evidence"].get("user")
                bit = {"account_guard": 3, "success_after_attack": 6}.get(d["rule"])
                if d["rule"] == "lockout_guard" and d["action"] == "temp_ban":
                    bit = 5
                if bit and u:
                    self._w("violation", subject="acct:" + u, bit=bit, rule=d["rule"], ref=refs[id(d)], reason=d["reason"][:200], at=self.clock())

    def link(self, src, kind, item, basis="inferred"):
        cur = self.links.get(src, {}).get(kind, set())
        if (item not in cur and len(cur) < 50) or (item in cur and basis.startswith("recorded") and not self.basis.get((src, item), "").startswith("recorded")):
            self._w("linked", src=src, kind=kind, item=item, basis=basis)

    def purge_evidence(self, s):
        ln = self.links.get(s, {})
        ev = {k: sorted(ln.get(k, ())) for k in ("accounts", "files", "procs")}
        ev["basis"] = {i: self.basis.get((s, i), "inferred") for k in ("files", "procs") for i in ev[k]}
        return ev

    def retention(self):
        """選用的保存期限（預設關閉）：整個來源閒置超過期限就捨棄其紀錄。"""
        r = self.lc["retention"]
        if not r["enabled"]:
            return
        now = self.clock()
        for s, h in list(self.lights.h.items()):
            if h and h[-1].get("at") is not None and now - h[-1]["at"] > r["days"] * 86400 and self.lights.active(s):
                self._w("forgotten", subject=s, days=r["days"], dropped=len(self.lights.active(s)))

    def violate(self, s, d, ref):
        if self._shielded(s):
            return
        if d["rule"] in L6.ONCE and any(x["rule"] in L6.ONCE for x in self.lights.active(s)):
            return
        was_rec, before = self.lights.recidivist(s), self.lights.value(s)
        bit = L6.RULE_BITS[d["rule"]]
        row = self._w("violation", subject=s, bit=bit, rule=d["rule"], ref=ref, reason=d["reason"][:200], v=L6.clear(before, bit), at=self.clock())
        v = self.lights.value(s)
        if d.get("confirmed"):
            self.request("perm_ban", s, "使用誘餌憑證，確認為攻擊者", row["n"])
        if self.lights.recidivist(s) and not was_rec:
            self._w("recidivist", subject=s, counts={str(k): n for k, n in self.lights.counts(s).items() if n})
            self.request("perm_ban", s, "附則累犯：同一位達 3 次或合計達 5 次", row["n"])
        if v == 0 and before != 0:
            ev = self.purge_evidence(s)
            self.request("purge", s, "V=0（坤）：就地清理本機上與該來源有關的工作階段、檔案與程序", row["n"], evidence=ev)

    def waive(self, s, which, reason, by="root"):
        if not reason or not reason.strip():
            return {"ok": False, "msg": "豁免必須附理由"}
        act = self.lights.active(s)
        if which == "all":
            refs = [x["n"] for x in act]
        elif re.fullmatch(r"bit[1-6]", which):
            refs = [x["n"] for x in act if x["bit"] == int(which[3])]
        elif re.fullmatch(r"[0-9]{1,15}", which):
            refs = [x["n"] for x in act if x["n"] == int(which)]
        else:
            return {"ok": False, "msg": "範圍須為 all、bit1–bit6 或紀錄編號"}
        if not refs:
            return {"ok": False, "msg": "沒有符合的未豁免違規"}
        self._w("waive", subject=s, refs=refs, reason=safe_display(reason, 200), by=by)
        return {"ok": True, "msg": f"已豁免 {len(refs)} 筆，V={self.lights.value(s)}（既有封鎖請另用 unban 解除）"}

    def device_ok(self, device, user=None):
        """曾成功登入、且自身沒有違規的裝置。"""
        if not self.cfg["shielding"]["shared"]["device_exempt"] or len(device) < 16:
            return False
        k = self._dev(device)
        u = self.devices.get(k)
        return u is not None and (user is None or u == user) and not self.lights.active(k)

    def access(self, ip, area, authed=False, mfa=False, device=""):
        """回傳 (放行, 原因)。"""
        if self.mode != "enforce" or self._shielded(ip):
            return True, ""
        if len(device) >= 16 and self.lc["enabled"] and self.lc["enforce_masks"]:
            why = self.lights.closed(self._dev(device), area)
            if why:
                return False, why
        if self.device_ok(device):
            ip = None        # 已驗證的裝置不承擔同一 IP 上其他人的紀錄
        if ip and self.bans.get(ip, 0) > self.clock():
            return False, "banned"
        if ip and self.perms and any(ipaddress.ip_address(ip) in _net(n) for n in self.perms):
            return False, "banned"
        if ip and self.lc["enabled"] and self.lc["enforce_masks"]:
            why = self.lights.closed(ip, area)
            if why:
                return False, why
        if area == "admin":
            if not authed:
                return False, "unauthenticated"
            if self.cfg["hooks"]["require_mfa_for_admin"] and not mfa:
                return False, "mfa_required"
        return True, ""

    def flooded(self, det):
        """偽造來源洪水：自動封鎖額度用完後，掃描類偵測不再逐筆寫入紀錄。"""
        if det["rule"] not in ("portscan", "slow_portscan"):
            return False
        now = self.clock()
        self.syn_seen = [t for t in getattr(self, "syn_seen", []) if abs(now - t) < 60]
        if len(self.syn_seen) >= max(120, 2 * self.r["max_auto_bans_per_minute"]):
            self.dropped = getattr(self, "dropped", 0) + 1
            return True
        if getattr(self, "dropped", 0):
            self._w("flood_suppressed", count=self.dropped, reason="連接埠掃描偵測過多，已略過部分紀錄")
            self.dropped = 0
        self.syn_seen.append(now)
        return False

    def handle(self, det, prior=0):
        row = self._w("detection", mode=self.mode, **{k: v for k, v in det.items() if k != "key"})
        n = row["n"]
        if det["action"] == "guard_account" and det.get("account"):
            self.guard(det["account"], n)
        elif det["src"] and det["action"] != "log":
            self.auto(det["action"], det["src"], n, sync=bool(det.get("sync")), prior=prior)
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

    def login_check(self, ip, user, device="", svc=""):
        """同步掛勾：應用程式驗證密碼之前先問。回傳 (是否放行, 原因)。"""
        user = user[:128]
        if self.mode != "enforce" or self._shielded(ip):
            return True, ""
        now = self.clock()
        ok, why = self.access(ip, "login", device=device)
        if not ok:
            return False, why
        if self.holds.get(ip, 0) > now:
            return False, "hold"
        fl = [t for t in self.inflight.get(ip, []) if now - 10 < t <= now]
        if len(fl) >= self.r["max_inflight_per_source"]:
            return False, "too_many_parallel"
        if not self.is_known(ip, user, device):
            guarded = self.guards.get(user, 0) > now
            used = self.guard_last.get(user, 0)
            if guarded and used >= self.r["guard_max_attempts"]:
                return False, "account_guard"
            if svc:
                why = self.policy.check(ip, user, svc)
                if why:
                    return False, why
            if guarded:
                self.guard_last[user] = used + 1; self.known_dirty = True
        fl.append(now); self.inflight[ip] = fl
        cap(self.inflight, 50000)
        return True, ""

    @staticmethod
    def _dev(device):
        return "dev:" + hashlib.sha256(device.encode("utf-8", "surrogatepass")).hexdigest()[:32]

    def is_known(self, ip, user, device=""):
        k = self.known.get(user[:128], ())
        return ip in k or (len(device) >= 16 and self._dev(device) in k)

    def login_done(self, ip, user, ok, flagged, device=""):
        user = user[:128]
        fl = self.inflight.get(ip)
        if fl:
            fl.pop()
            if not fl:
                del self.inflight[ip]
        if ok and not flagged:
            if len(device) >= 16:
                cap(self.devices, 100000)
                self.devices[self._dev(device)] = user; self.known_dirty = True
            cap(self.known, 100000)
            s = self.known.setdefault(user, [])
            for key in [ip] + ([self._dev(device)] if len(device) >= 16 else []):
                if key not in s:
                    s.append(key); del s[:-20]; self.known_dirty = True

    def auto(self, action, ip, ref, sync=False, prior=0):
        if action not in AUTO_ACTIONS or action == "guard_account":
            self._w("refused", action=action, target=str(ip), ref=ref, reason="此動作不得自動執行")
            return False
        now = self.clock()
        try:
            ip = self.check(action, ip)
        except Refused as e:
            self._w("refused", action=action, target=str(ip), ref=ref, reason=str(e))
            return False
        if self.bans.get(ip, 0) > now or str(ipaddress.ip_network(ip, strict=False)) in self.perms:
            return False
        if action == "rate_limit" and self.slows.get(ip, 0) > now:
            return False
        if action == "hold":
            if self.holds.get(ip, 0) > now:
                return False
            secs = self.r["hold_seconds"]
            if not sync and (self.cfg["shielding"]["shared"]["hook_only"] or self._use_proxy_layer(ip)):
                sync = True          # 只在掛勾層或反向代理後方處置時不動防火牆
            if not sync:
                try:
                    self.fw.ban(ip, secs)
                except Exception as e:
                    self._w("failed", action=action, target=ip, ref=ref, error=str(e)[:300])
                    return False
            self._w("executed", action=action, target=ip, ref=ref, mode=self.mode, by="auto", at=now, until=now + secs, sync=sync)
            return True
        if action == "temp_ban":
            while self.recent and not now - 60 <= self.recent[0] <= now:
                self.recent.popleft()
            if len(self.recent) >= self.r["max_auto_bans_per_minute"]:
                self._w("refused", action=action, target=ip, ref=ref, reason="超過每分鐘自動封鎖上限，只記錄")
                return False
            self.recent.append(now)
        secs = self.r["temp_ban_seconds" if action == "temp_ban" else "rate_limit_seconds"]
        if action == "temp_ban" and self.lc["enabled"]:
            secs = L6.penalty(prior, secs, max(secs, self.lc["max_ban_seconds"]))
        self.blocked_at[ip] = now
        cap(self.blocked_at, 50000)
        # 偵測紀錄已先寫入，這裡直接執行以縮短封鎖延遲
        via_proxy = self._use_proxy_layer(ip)
        hook_only = (action == "temp_ban" and self.cfg["shielding"]["shared"]["hook_only"]) or via_proxy
        try:
            if not hook_only:
                (self.fw.ban if action == "temp_ban" else self.fw.slow)(ip, secs)
        except Exception as e:
            self._w("failed", action=action, target=ip, ref=ref, error=str(e)[:300])
            return False
        cf_rule = None
        if via_proxy and action == "temp_ban" and self.cf_api and self.cf_api.enabled and self.mode == "enforce":
            try:
                cf_rule = self.cf_api.ban(ip, secs)
                if cf_rule:
                    self.cf_rules[ip] = cf_rule
            except Exception as e:
                self._w("failed", action="cloudflare_ban", target=ip, ref=ref, error=str(e)[:300])
        extra_meta = {}
        if hook_only:
            extra_meta["hook_only"] = True
        if via_proxy:
            extra_meta["via_proxy"] = True
        if cf_rule:
            extra_meta["cf_rule"] = cf_rule
        self._w("executed", action=action, target=ip, ref=ref, mode=self.mode, by="auto", at=now, until=now + secs, seconds=secs, **extra_meta)
        if action == "temp_ban":
            h = [t for t in self.history.get(ip, []) if t >= now - self.r["repeat_window_seconds"]]
            if len(h) >= self.r["repeat_bans_for_perm"]:
                self.request("perm_ban", ip, f"同一來源在 {self.r['repeat_window_seconds']} 秒內被暫時封鎖 {len(h)} 次", ref)
        return True

    # ---------- 審批 ----------
    def _target_type(self, action, t):
        if action in ("perm_ban", "block_subnet", "purge"):
            return "ip6" if ":" in t else "ip4"
        if action in ("lock_account", "cut_egress", "egress_on", "egress_off", "egress_enable"):
            return "account"
        if action == "kill_process":
            return "proc"
        return action

    def pending_summary(self):
        """回傳待審佇列彙總，避免大量同類請求淹沒審批者。"""
        by_act = {}
        for p in self.pending.values():
            a = p["action"]
            e = by_act.setdefault(a, {"requests": 0, "total_events": 0, "targets": []})
            e["requests"] += 1
            e["total_events"] += int(p.get("count", 1))
            for x in p.get("targets", [p["target"]]):
                if x not in e["targets"] and len(e["targets"]) < 20:
                    e["targets"].append(x)
        return by_act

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
        now = self.clock()
        for p in self.pending.values():
            if p["action"] == action and (p["target"] == t or t in p.get("targets", ())):
                return p["id"]
        # 審批防淹沒：偵測器在視窗內提出同類型動作時合併計數，避免待審佇列被塞爆
        if by == "detector":
            while self.req_recent and not now - 60 <= self.req_recent[0] <= now:
                self.req_recent.popleft()
            max_rpm = int(self.r.get("max_pending_requests_per_minute", 20))
            if len(self.req_recent) >= max_rpm:
                self._w("refused", action=action, target=t, ref=ref, reason="待審請求超過每分鐘上限，已限流")
                return None
            coal_win = int(self.r.get("approval_coalesce_seconds", 300))
            ttype = self._target_type(action, t)
            if coal_win > 0 and action in ("perm_ban", "block_subnet"):
                for rid, p in self.pending.items():
                    if p.get("by") == "detector" and p["action"] == action and p.get("target_type") == ttype:
                        created = p.get("created_at", p["expires"] - self.r["approval_timeout_seconds"])
                        if abs(now - created) <= coal_win:
                            targets = list(p.get("targets", [p["target"]]))
                            if t not in targets and len(targets) < 50:
                                targets.append(t)
                            cnt = int(p.get("count", 1)) + 1
                            self._w("coalesced", id=rid, action=action, target=t, count=cnt, targets=targets, ref=ref)
                            self.req_recent.append(now)
                            return rid
        # 保留 2 個名額給管理者手動提出，避免攻擊者塞滿佇列
        room = self.r["max_pending"] - (2 if by == "detector" and self.r["max_pending"] >= 10 else 0)
        if len(self.pending) >= room:
            self._w("refused", action=action, target=t, ref=ref, reason="待審佇列已滿")
            return None
        rid = secrets.token_hex(3)
        shown = t.split("@")[0] if action == "kill_process" else t
        if by == "detector":
            self.req_recent.append(now)
        self._w("requested", id=rid, action=action, target=t, targets=[t], count=1,
                target_type=self._target_type(action, t), created_at=now,
                reason=safe_display(reason), ref=ref, by=by,
                evidence=evidence or {}, phrase=confirm_text(f"批准 {rid} {shown}"),
                expires=now + self.r["approval_timeout_seconds"])
        return rid

    def expire(self):
        now = self.clock()
        for rid, p in list(self.pending.items()):
            if p["expires"] <= now or p["expires"] > now + self.r["approval_timeout_seconds"] + 60:
                self._w("expired", id=rid, action=p["action"], target=p["target"])
        self.inflight = {k: v for k, v in self.inflight.items() if v and v[-1] > now - 10}
        self.policy.fly = {k: v for k, v in self.policy.fly.items() if v and v[-1] > now - 10}
        for m in (self.bans, self.slows, self.holds, self.guards):
            for ip in [i for i, u in m.items() if u <= now]:
                del m[ip]
                if m is self.bans and ip in self.cf_rules and self.cf_api:
                    rid_cf = self.cf_rules.pop(ip, None)
                    try:
                        self.cf_api.unban(rid_cf)
                    except Exception:
                        pass
        self.guard_last = {k: v for k, v in self.guard_last.items() if k in self.guards}
        if len(self.history) > 20000:
            w = self.r["repeat_window_seconds"]
            self.history = {k: v for k, v in self.history.items() if v[-1] >= now - w}
            cap(self.history, 50000)

    def decide(self, rid, approve, phrase="", by="root"):
        self.expire()
        p = self.pending.get(rid) if isinstance(rid, str) else None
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
                for tgt in p.get("targets", [t]):
                    try:
                        nt = self.check(a, tgt)
                        self.fw.perm(nt)
                    except Refused:
                        pass
            elif a == "ssh_keys_only":
                from . import priv_helper
                ok_k, msg_k = priv_helper.apply_ssh_keys_only()
                if not ok_k:
                    raise RuntimeError(msg_k)
                extra["detail"] = msg_k
            elif a == "cut_egress":
                extra["uid"] = self.host.uid(t); self.fw.cut(extra["uid"])
            elif a.startswith("egress_"):
                if not live:
                    raise Refused("監看模式下不變更連外管制")
                pol = {u: {"uid": p["uid"], "allow": set(p["allow"])} for u, p in self.pol.items()}
                if a == "egress_on":
                    extra["uid"] = self.host.uid(t); pol[t] = {"uid": extra["uid"], "allow": set()}
                elif a == "egress_enable":
                    allow = sorted({str(ipaddress.ip_network(x)) for x in (p.get("evidence") or {}).get("allow", [])})
                    extra.update(uid=self.host.uid(t), allow=allow); pol[t] = {"uid": extra["uid"], "allow": set(allow)}
                elif a == "egress_off":
                    del pol[t]
                else:
                    u, net = t.split(",", 1)
                    (pol[u]["allow"].add if a == "egress_allow" else pol[u]["allow"].discard)(net)
                self.egress.apply(self._polmap(pol))
            elif a == "purge" and live:
                extra.update(self._purge(t, p.get("evidence") or {}))
            elif a == "kill_process" and live:
                pid, start = map(int, t.split("@")); self.host.kill(pid, start)
            elif a == "review_hardware":
                extra["acknowledged"] = True      # 只表示管理者已知悉，不變更系統
            elif a == "lock_account" and live:
                extra["prev_expiry"] = self.host.expiry(t); self.host.lock(t)
        except Exception as e:
            self._w("failed", **base, error=str(e)[:300])
            return {"ok": False, "msg": f"已批准但未執行：{e}"}
        self._w("executed", **base, ref=p["ref"], mode=self.mode, at=self.clock(), **extra)
        return {"ok": True, "msg": f"已執行 {a} {t}" if live else f"監看模式：只記錄，未實際執行 {a} {t}"}

    def _purge(self, ip, ev):
        """只清理審批畫面上列出的項目，全部在本機進行。"""
        res = {"accounts": list(ev.get("accounts", [])), "sessions_killed": 0,
               "quarantined": [], "killed": [], "skipped": []}
        try:
            res["sessions_killed"] = self.host.kill_sessions(ip)
        except Exception as e:
            res["skipped"].append(f"sessions: {e}")
        dest = os.path.join(str(self.log.dir), "quarantine")
        for f in ev.get("files", []):
            try:
                res["quarantined"].append(self.host.quarantine(f, self.cfg["host"]["web_roots"], dest))
            except Exception as e:
                res["skipped"].append(f"{f}: {e}")
        for t in ev.get("procs", []):
            try:
                self.check("kill_process", t)
                pid, start = map(int, t.split("@")); self.host.kill(pid, start); res["killed"].append(t)
            except Exception as e:
                res["skipped"].append(f"{t}: {e}")
        for k in [k for k, u in self.devices.items() if u in res["accounts"]]:
            del self.devices[k]; self.known_dirty = True
        for u in res["accounts"]:
            if u in self.known:
                self.known[u] = [k for k in self.known[u] if k != ip]; self.known_dirty = True
        return res

    def release(self, target, by="root"):
        """解除處置。恢復原狀屬低風險，管理者可直接做，但仍記錄。"""
        done = []
        try:
            target = norm_ip(target)
        except ValueError:
            pass
        if ":" in target and "/" not in target and not any(target in m for m in (self.holds, self.bans, self.slows)):
            sk = subject_key(target, int(self.r.get("ipv6_prefix", 64)))
            if any(sk in m for m in (self.holds, self.bans, self.slows)):
                target = sk
        extra = self.policy.forget(target)
        if "storm" in extra:
            self._w("released", target=target, what=extra, mode=self.mode, by=by)
            return {"ok": True, "msg": f"已解除 {target} 的分散式攻擊模式，{self.policy.c['storm']['seconds']} 秒內不再自動進入"}
        if extra and not any(target in m for m in (self.guards, self.holds, self.bans, self.slows, self.locks, self.cuts)):
            self._w("released", target=target, what=extra, mode=self.mode, by=by)
            return {"ok": True, "msg": f"已解除 {target}（{', '.join(extra)}）"}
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
            key = str(net.network_address) if net.num_addresses == 1 else str(net)
            if net.num_addresses == 1 or net.version == 6:
                for m, k in ((self.bans, "ban"), (self.slows, "slow")):
                    if key in m:
                        self.fw.remove(k, key); done.append(k)
                        if m is self.bans and key in self.cf_rules and self.cf_api:
                            rid_cf = self.cf_rules.pop(key, None)
                            try:
                                self.cf_api.unban(rid_cf)
                            except Exception:
                                pass
                self.on_forget(key)
            if not done:
                return {"ok": True, "msg": f"已解除 {net}"} if found else {"ok": False, "msg": "這個目標目前沒有處置"}
        self._w("released", target=key, what=done, mode=self.mode, by=by)
        return {"ok": True, "msg": f"已解除 {key}（{', '.join(done)}）"}
