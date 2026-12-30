"""歸屬紀錄：用 fanotify 記下是哪個程序寫了網站目錄裡的檔案，並保存程序譜系。
auditd 的規則可能已被其他工具鎖住，所以改用 fanotify。"""
import ctypes, ipaddress, os, re, struct, subprocess, threading, time
from collections import OrderedDict
from .gate import proc_comm, proc_start
from .util import norm_ip

FAN_CLOSE_WRITE, FAN_EVENT_ON_CHILD = 0x8, 0x08000000


def ppid(pid):
    try:
        with open(f"/proc/{pid}/stat", errors="replace") as f:
            return int(f.read().rsplit(")", 1)[1].split()[1])
    except (OSError, IndexError, ValueError):
        return 0


def _real_sshd(pid):
    """程序名稱可自行更改，所以核對執行檔確實是系統的 sshd。"""
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return False
    return exe.startswith(("/usr/sbin/sshd", "/usr/lib/openssh/sshd", "/usr/libexec/openssh/sshd", "/usr/lib/ssh/sshd"))


def ssh_peer(pid):
    """若程序譜系上有 sshd 連線，回傳該連線的遠端位址。"""
    out = subprocess.run(["ss", "-Htnp", "state", "established"], capture_output=True, text=True, errors="replace", timeout=5).stdout
    for line in out.splitlines():
        if f'"sshd",pid={pid},' in line or f'"sshd-session",pid={pid},' in line:
            try:
                return norm_ip(line.split()[3].rsplit(":", 1)[0].strip("[]"))
            except (ValueError, IndexError):
                pass
    return None


def peers(pid):
    out = subprocess.run(["ss", "-Htnp", "state", "established"], capture_output=True, text=True, errors="replace", timeout=5).stdout
    res = set()
    for line in out.splitlines():
        if f"pid={pid}," in line:
            try:
                ip = norm_ip(line.split()[3].rsplit(":", 1)[0].strip("[]"))
                if not ipaddress.ip_address(ip).is_loopback:
                    res.add(ip)
            except (ValueError, IndexError):
                pass
    return sorted(res)


class Lineage:
    def __init__(self):
        self.p = OrderedDict()     # pid -> (start, ppid, comm, uid)
        self.lock = threading.Lock()

    def note(self, pid):
        try:
            with open(f"/proc/{pid}/stat", errors="replace") as f:
                raw = f.read()
            comm = raw[raw.index("(") + 1:raw.rindex(")")]
            rest = raw.rsplit(")", 1)[1].split()
            rec = (int(rest[19]), int(rest[1]), comm, os.stat(f"/proc/{pid}").st_uid)
        except (OSError, IndexError, ValueError):
            return self.p.get(pid)
        with self.lock:
            self.p[pid] = rec; self.p.move_to_end(pid)
            while len(self.p) > 20000:
                self.p.popitem(last=False)
        return rec

    def facts(self, pid):
        rec = self.note(pid)
        if not rec:
            return {"pid": pid, "alive": False, "lineage": [], "ssh_peer": None, "peers": []}
        chain, cur, peer, seen = [], pid, None, set()
        while cur > 1 and cur not in seen and len(chain) < 20:
            seen.add(cur)
            r = self.note(cur)
            if not r:
                break
            chain.append(f"{r[2]}[{cur}@{r[0]}]")
            if r[2].startswith("sshd") and peer is None and _real_sshd(cur):
                peer = ssh_peer(cur)
            cur = r[1]
        try:
            with open(f"/proc/{pid}/loginuid") as f:
                auid = int(f.read())
        except (OSError, ValueError):
            auid = None
        return {"pid": pid, "start": rec[0], "uid": rec[3], "comm": rec[2], "auid": None if auid == 4294967295 else auid,
                "lineage": chain, "ssh_peer": peer, "peers": [] if peer else peers(pid)}


class Writer:
    """fanotify 監看網站目錄，記下寫入者。"""
    def __init__(self, roots, exts, lineage):
        self.roots = [os.path.realpath(r) for r in roots if os.path.isdir(r)]
        self.exts, self.lin = tuple(exts), lineage
        self.seen = OrderedDict()
        self.live = False
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
        self.fd = self.libc.fanotify_init(0x1 | 0x2, os.O_RDONLY | os.O_LARGEFILE)   # CLOEXEC|NONBLOCK
        if self.fd < 0:
            return
        self.marked = set()
        self.mark()
        self.live = bool(self.marked)
        if self.live:
            threading.Thread(target=self._loop, daemon=True).start()

    def mark(self):
        for r in self.roots:
            for d, _, _ in os.walk(r):
                if d in self.marked or len(self.marked) > 8000:
                    continue
                if self.libc.fanotify_mark(self.fd, 1, FAN_CLOSE_WRITE | FAN_EVENT_ON_CHILD, -100, os.fsencode(d)) == 0:
                    self.marked.add(d)

    def _loop(self):
        import select
        while True:
            select.select([self.fd], [], [], 5)
            try:
                buf = os.read(self.fd, 65536)
            except OSError:
                continue
            i = 0
            while i + 24 <= len(buf):
                ln, _, _, _, _, fd, pid = struct.unpack_from("=IBBHQii", buf, i)
                if ln <= 0:
                    break
                i += ln
                if fd < 0:
                    continue
                try:
                    path = os.readlink(f"/proc/self/fd/{fd}")
                except OSError:
                    path = ""
                finally:
                    os.close(fd)
                name = os.path.basename(path).lower()
                if pid != os.getpid() and any(e in name for e in self.exts):
                    try:
                        f = self.lin.facts(pid)
                    except Exception:
                        f = {"pid": pid, "lineage": []}
                    f["at"] = time.time()
                    self.seen[path] = f
                    while len(self.seen) > 2000:
                        self.seen.popitem(last=False)

    def get(self, path):
        return self.seen.get(os.path.realpath(path))
