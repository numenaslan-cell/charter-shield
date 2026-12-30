"""事件來源：sshd、網頁存取紀錄、登入掛勾、TCP SYN、程序啟動、網站目錄新檔。"""
import ctypes, functools, json, os, pwd, queue, re, socket, stat, struct, subprocess, threading, time
from datetime import datetime
from .gate import proc_comm, proc_start
from .signatures import SHELLS
from .util import clean_str, norm_ip

# 使用者名稱由攻擊者控制，所以一律從行尾比對，避免名稱裡夾帶假 IP 嫁禍別人
_FAIL = re.compile(r"^Failed (?:password|publickey|keyboard-interactive/pam) for (?P<inv>invalid user )?(?P<u>.*) from (?P<ip>[0-9a-fA-F:.]+) port \d+(?: ssh2)?(?:: (?:\S+ (?:SHA256|MD5):\S+(?: ID .*)?|[^:]*))?$")
_FAIL_CERT = re.compile(r"^Failed publickey for (?P<inv>invalid user )?(?P<u>.*?) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2: \S+-CERT\S* (?:SHA256|MD5):\S+ ID ")
_INV = re.compile(r"^Invalid user (?P<u>.*) from (?P<ip>[0-9a-fA-F:.]+) port \d+(?: \[preauth\])?$")
_OK = re.compile(r"^Accepted \S+ for (?P<u>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+")


def parse_ssh(msg):
    if len(msg) > 4096:
        msg = msg[:1024] + msg[-3072:]
    m = _OK.match(msg)
    ok = bool(m)
    if not m:
        m = _INV.match(msg) or _FAIL.match(msg)
        if m and " ID " in msg and m.re is _FAIL:   # 憑證 ID 可能夾帶假位址，改取第一個金鑰指紋前的位址
            m = _FAIL_CERT.match(msg) or m
        if not m or m.groupdict().get("inv"):   # 不存在的帳號已由 Invalid user 那行算過
            return None
    try:
        return norm_ip(m["ip"]), m["u"][:128], ok
    except ValueError:
        return None


_SYSLOG = re.compile(r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\S+)\s+\S+\s+sshd(?:-session|-auth)?\[\d+\]: (?P<m>.*)$")


def parse_syslog(line):
    # 只認第一個出現的 tag，避免別的程式在訊息裡偽造 sshd
    m = _SYSLOG.match(line)
    return parse_ssh(m["m"]) if m else None


_WEB = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<t>[^\]]+)\] "(?P<req>[^"]*)" (?P<s>\d{3}) ')
_UA = re.compile(r'^\S+ \S+ \S+ \[[^\]]+\] "[^"]*" \d{3} \S+ "[^"]*" "([^"]*)"')
_MSEC = re.compile(r" msec=(\d{1,11}\.\d{1,9})\s*$")


@functools.lru_cache(maxsize=4096)
def _web_ts(t):
    return datetime.strptime(t, "%d/%b/%Y:%H:%M:%S %z").timestamp()


_XFF_LOG = re.compile(r'\bxff="([^"]{0,1024})"')
_CF_LOG = re.compile(r'\bcf_ip="([^"]{0,256})"')


def parse_web(line, proxy=None):
    """nginx / apache combined 格式。行尾可選加 msec=$msec、xff="..."、cf_ip="..."。"""
    m = _WEB.match(line)
    if not m:
        return None
    try:
        ip = norm_ip(m["ip"])
        ms = _MSEC.search(line)
        if ms and line.count('"', m.end(), ms.start()) % 2:   # 落在引號欄位裡的不算
            ms = None
        ts = float(ms[1]) if ms else _web_ts(m["t"])
    except (ValueError, OverflowError):
        return None
    if proxy is not None and proxy.enabled:
        hdrs = {}
        xm = _XFF_LOG.search(line, m.end())
        if xm and xm[1] != "-":
            hdrs["X-Forwarded-For"] = xm[1]
        cm = _CF_LOG.search(line, m.end())
        if cm and cm[1] != "-":
            hdrs["CF-Connecting-IP"] = cm[1]
        if hdrs:
            ip, _, _ = proxy.resolve(ip, hdrs)
    parts = m["req"].split(" ")
    ua = _UA.match(line)
    return ts, ip, (parts[1] if len(parts) > 1 else parts[0]), int(m["s"]), bool(ms), (ua[1] if ua else "")


def parse_hook(line):
    """通用登入掛勾：一行一個 JSON {"ip": "...", "user": "...", "success": false, "service": "web"}"""
    try:
        d = json.loads(line)
        svc = re.sub(r"[^a-z0-9_-]", "", str(d.get("service", "web")).lower())[:20] or "web"
        if not isinstance(d.get("success", False), bool) or not isinstance(d["user"], str):
            return None
        return norm_ip(d["ip"]), clean_str(d["user"][:128]), d.get("success", False), ("hook-ssh" if svc == "ssh" else svc)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None


class Tail:
    """從檔尾開始追蹤，支援輪替與截斷。"""
    def __init__(self, path):
        self.path, self.f, self.ino, self.buf = path, None, None, b""
        self._open(end=True)

    def _open(self, end):
        try:
            st = os.lstat(self.path)
            flags = os.O_RDONLY | os.O_NONBLOCK
            if not (stat.S_ISLNK(st.st_mode) and st.st_uid in (0, os.geteuid())):
                flags |= os.O_NOFOLLOW          # 只跟隨 root 或自己建立的連結
            fd = os.open(self.path, flags)
            if not stat.S_ISREG(os.fstat(fd).st_mode):   # FIFO、裝置檔會卡住主迴圈
                os.close(fd); return
            f = os.fdopen(fd, "rb")
        except OSError:
            return
        if end:
            f.seek(0, 2)
        self.f, self.ino, self.buf = f, os.fstat(f.fileno()).st_ino, b""

    def _read(self):
        data = self.buf + self.f.read(4 << 20)
        *lines, self.buf = data.split(b"\n")
        self.buf = self.buf[-(1 << 16):]
        return [(l if len(l) <= 16384 else l[:8192] + l[-8192:]).decode("utf-8", "replace") for l in lines]

    def lines(self):
        out = []
        try:
            st = os.stat(self.path)
        except OSError:
            st = None
        if self.f:
            out += self._read()
            if st and st.st_ino != self.ino:
                for _ in range(8):              # 輪替前把舊檔讀完（有上限）
                    more = self._read()
                    if not more:
                        break
                    out += more
                self.f.close(); self.f = None
            elif st and os.fstat(self.f.fileno()).st_size < self.f.tell():   # 讀完再取大小，避免把成長中的檔案誤判為截斷
                self.f.seek(0); self.buf = b""
        if not self.f and st:
            self._open(end=False)
            if self.f:
                out += self._read()
        return out


def offer(q, item):
    """佇列滿了就丟棄可丟的事件，不讓背景執行緒卡住。"""
    try:
        q.put_nowait(item)
        return True
    except queue.Full:
        return False


def _bg(fn):
    t = threading.Thread(target=fn, daemon=True); t.start(); return t


class Journal:
    def __init__(self, q):
        # _UID=0 由 journald 填寫，一般使用者無法用 logger 偽造
        self.p = subprocess.Popen(["journalctl", "-f", "-n", "0", "-o", "json", "_UID=0",
                                   "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sshd-auth"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        def loop():
            for line in self.p.stdout:
                try:
                    d = json.loads(line)
                    r = parse_ssh(d["MESSAGE"]) if isinstance(d.get("MESSAGE"), str) else None
                    if r:
                        q.put(("auth", float(d["__REALTIME_TIMESTAMP"]) / 1e6, *r, "ssh"))
                except (ValueError, KeyError, TypeError, AttributeError):
                    pass
        _bg(loop)

    def stop(self):
        self.p.terminate()


# ---------- TCP SYN 擷取 ----------
def _bpf():
    """只收 SYN=1、ACK=0 的 TCP（IPv4 與無延伸標頭的 IPv6）。"""
    L = lambda c, k, jt=0, jf=0: (c, jt, jf, k)
    return [
        L(0x28, 0xfffff000),          # 0 A = skb protocol
        L(0x15, 0x0800, 0, 7),        # 1 ipv4?
        L(0x30, 9),                   # 2
        L(0x15, 6, 0, 12),            # 3
        L(0x28, 6),                   # 4 frag
        L(0x45, 0x1fff, 10, 0),       # 5
        L(0xb1, 0),                   # 6 X = ihl
        L(0x50, 13),                  # 7
        L(0x05, 4),                   # 8 -> 13
        L(0x15, 0x86dd, 0, 6),        # 9
        L(0x30, 6),                   # 10
        L(0x15, 6, 0, 4),             # 11
        L(0x30, 53),                  # 12
        L(0x54, 0x12),                # 13
        L(0x15, 0x02, 0, 1),          # 14
        L(0x06, 128),                 # 15
        L(0x06, 0),                   # 16
    ]


def parse_syn(pkt):
    if len(pkt) >= 40 and pkt[0] >> 4 == 4:
        ihl = (pkt[0] & 15) * 4
        if len(pkt) < ihl + 14 or pkt[9] != 6 or pkt[ihl + 13] & 0x12 != 2:
            return None
        return socket.inet_ntop(socket.AF_INET, pkt[12:16]), struct.unpack("!H", pkt[ihl + 2:ihl + 4])[0]
    if len(pkt) >= 60 and pkt[0] >> 4 == 6 and pkt[6] == 6 and pkt[53] & 0x12 == 2:
        return socket.inet_ntop(socket.AF_INET6, pkt[8:24]), struct.unpack("!H", pkt[42:44])[0]
    return None


class SynCapture:
    def __init__(self, q, ifaces):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        prog = _bpf()
        raw = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *i) for i in prog))
        fprog = struct.pack("HL", len(prog), ctypes.addressof(raw))
        self.s.setsockopt(socket.SOL_SOCKET, 26, fprog)   # SO_ATTACH_FILTER
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        def loop():
            while True:
                try:
                    pkt, addr = self.s.recvfrom(128)
                except OSError:
                    return
                if addr[2] != 0 or addr[0] == "lo":      # 只看送進本機的
                    continue
                if ifaces and addr[0] not in ifaces:
                    continue
                if not ifaces and addr[0].startswith(("docker", "br-", "veth")):
                    continue
                r = parse_syn(pkt)
                if r:
                    offer(q, ("syn", time.time(), *r))
        _bg(loop)


# ---------- 程序 ----------
_users = {}


def uname(uid):
    if uid not in _users:
        try:
            _users[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            _users[uid] = str(uid)
    return _users[uid]


def ancestors(pid, depth=3):
    out = []
    try:
        for _ in range(depth):
            with open(f"/proc/{pid}/stat", errors="replace") as f:
                pid = int(f.read().rsplit(")", 1)[1].split()[1])
            if pid <= 1:
                break
            out.append(proc_comm(pid))
    except (OSError, IndexError, ValueError):
        pass
    return tuple(out)


def stdio_is_tcp(pid):
    """stdin 與 stdout 是否都接到 TCP 連線（unix socket 不算）。"""
    try:
        links = [os.readlink(f"/proc/{pid}/fd/{i}") for i in (0, 1)]
    except OSError:
        return False
    if not all(l.startswith("socket:[") for l in links):
        return False
    inodes = {l[8:-1] for l in links}
    found = set()
    for t in ("tcp", "tcp6"):
        try:
            with open(f"/proc/{pid}/net/{t}") as f:
                for line in f:
                    p = line.split()
                    if len(p) > 9 and p[9] in inodes:
                        found.add(p[9])
        except OSError:
            pass
    return found == inodes


def proc_info(pid):
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            argv = [a.decode("utf-8", "replace") for a in f.read(8192).split(b"\0") if a]
    except OSError:
        return None
    start = proc_start(pid)
    if not argv or start is None:
        return None
    comm = proc_comm(pid)
    return pid, start, uname(uid), comm, argv, ancestors(pid), (comm in SHELLS and stdio_is_tcp(pid))


class ProcWatch:
    """netlink proc connector 即時收 exec 事件；收不到時退回輪詢 /proc。"""
    def __init__(self, q, interesting):
        self.q, self.interesting, self.seen = q, interesting, {}
        self.live = False
        self.lineage = None
        for pid in self._pids():          # 啟動前就存在的程序當基準
            self.seen[pid] = proc_start(pid)
        try:
            s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 11)
            s.bind((os.getpid(), 1))
            body = struct.pack("=I", 1)
            hdr = struct.pack("=IHHII", 40, 3, 0, 0, os.getpid()) + struct.pack("=IIIIHH", 1, 1, 0, 0, 4, 0)
            s.send(hdr + body)
            self.s, self.live = s, True
            _bg(self._loop)
        except OSError:
            pass

    def _pids(self):
        return [int(p) for p in os.listdir("/proc") if p.isdigit()]

    def _look(self, pid):
        info = proc_info(pid)
        if info and self.interesting(info):
            self.q.put(("proc", time.time(), *info))

    def _loop(self):
        while True:
            try:
                data = self.s.recv(4096)
            except OSError:
                time.sleep(0.01); continue
            if len(data) >= 56:
                what = struct.unpack_from("=I", data, 36)[0]
                if what == 1 and self.lineage and len(data) >= 68:   # PROC_EVENT_FORK
                    self.lineage.note(struct.unpack_from("=I", data, 64)[0])
                if what == 2:   # PROC_EVENT_EXEC
                    if self.lineage:
                        self.lineage.note(struct.unpack_from("=I", data, 52)[0])
                    self._look(struct.unpack_from("=I", data, 52)[0])

    def poll(self):
        cur = {}
        for pid in self._pids():
            st = proc_start(pid)
            cur[pid] = st
            if self.seen.get(pid) != st:
                self._look(pid)
            elif proc_comm(pid) in SHELLS and stdio_is_tcp(pid):   # 啟動後才把輸出接到網路
                self._look(pid)
        self.seen = cur


# ---------- 網站目錄 ----------
class FileWatch:
    """定期比對網站目錄的檔案清單。不跟隨符號連結。"""
    def __init__(self, roots, exts, limit=200000):
        self.roots, self.exts, self.limit = roots, tuple(exts), limit
        self.known = self.scan()

    def scan(self):
        found, n = {}, 0
        for root in self.roots:
            for d, _, files in os.walk(root):
                for f in files:
                    n += 1
                    if n > self.limit:
                        return found
                    low = f.lower()
                    if any(e in low for e in self.exts):
                        p = os.path.join(d, f)
                        try:
                            st = os.lstat(p)
                        except OSError:
                            continue
                        found[p] = (st.st_ino, st.st_uid)
        return found

    def poll(self):
        cur = self.scan()
        new = [(p, uname(v[1])) for p, v in cur.items() if p not in self.known]
        self.known = cur
        return new
