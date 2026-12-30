"""硬體防線（v0.5）：電壓介面、微碼、ECC 修正錯誤與開機參數／MSR 異動。

只讀取核心提供的狀態檔，不讀寫 MSR 本身。資訊不足時一律回報「無法判定」，不推測。
實體接觸造成的硬體竄改與硬體設計缺陷不在軟體能處理的範圍內。
"""
import ctypes, glob, shutil, hashlib, os, re, select, struct, threading, time

BLACKLIST_FILE = "/etc/modprobe.d/charter-shield-msr.conf"
BLACKLIST_TEXT = "# 由 charter-shield hardware --harden 寫入：禁止載入 msr 模組（CPU 型號特定暫存器，含電壓控制介面）\nblacklist msr\ninstall msr /bin/false\n"
MODPROBE_DIRS = ("/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d", "/lib/modprobe.d", "/usr/lib/modprobe.d")
BOOT_FILES = ("/etc/default/grub", "/etc/default/grub.d", "/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/etc/kernel/cmdline")
MSR_DEV = re.compile(r"^/dev/cpu/[0-9]{1,5}/msr$")


def _read(path, limit=65536):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        return os.read(fd, limit).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)


# ---------- 1. 電壓介面 ----------
def lockdown(root=""):
    """回傳 (狀態, 說明)。狀態：locked / none / unknown。"""
    t = _read(root + "/sys/kernel/security/lockdown")
    if t is None:
        return "unknown", "讀不到 /sys/kernel/security/lockdown（核心未啟用 lockdown 支援或 securityfs 未掛載），無法判定"
    m = re.search(r"\[(\w+)\]", t)
    if not m:
        return "unknown", "lockdown 狀態格式無法辨識，無法判定"
    cur = m[1]
    if cur in ("integrity", "confidentiality"):
        return "locked", f"核心 lockdown：{cur}"
    return "none", f"核心 lockdown：{cur}（未鎖定）"


def _modprobe_files(root=""):
    out = []
    for d in MODPROBE_DIRS:
        try:
            out += sorted(glob.glob(root + d + "/*.conf"))
        except OSError:
            pass
    return out


def msr_blacklisted(root=""):
    """回傳 (是否封鎖, 來源檔)。blacklist msr 或 install msr /bin/false|true 都算。"""
    for f in _modprobe_files(root):
        t = _read(f)
        if t is None:
            continue
        for line in t.splitlines():
            w = line.split("#", 1)[0].split()
            if len(w) >= 2 and w[0] == "blacklist" and w[1] == "msr":
                return True, f[len(root):]
            if len(w) >= 3 and w[0] == "install" and w[1] == "msr" and os.path.basename(w[2]) in ("false", "true"):
                return True, f[len(root):]
    return False, ""


def msr_loaded(root=""):
    t = _read(root + "/proc/modules", 1 << 20)
    listed = None if t is None else any(line.split()[:1] == ["msr"] for line in t.splitlines())
    if listed:
        return True
    if os.path.isdir(root + "/sys/module/msr"):     # 編進核心的模組不會出現在 /proc/modules
        return True
    return listed


def msr_builtin(root="", release=None):
    listed = _read(root + "/proc/modules", 1 << 20)
    if os.path.isdir(root + "/sys/module/msr") and listed is not None and not any(l.split()[:1] == ["msr"] for l in listed.splitlines()):
        return True
    release = release or os.uname().release
    if not re.fullmatch(r"[\w.+-]{1,128}", release):
        return None
    for base in ("/lib/modules/", "/usr/lib/modules/"):
        t = _read(root + base + release + "/modules.builtin", 1 << 20)
        if t is not None:
            return any(line.strip().endswith("/msr.ko") or line.strip().endswith("/msr.ko.xz") or line.strip().endswith("/msr.ko.zst") for line in t.splitlines())
    return None


def msr_devices(root=""):
    return sorted(p[len(root):] for p in glob.glob(root + "/dev/cpu/*/msr"))


def harden(path=BLACKLIST_FILE):
    """寫入 modprobe.d 封鎖檔。不覆蓋別人的檔案，不跟隨符號連結。下次開機生效；已載入的模組不會被卸載。"""
    if os.path.lexists(path):
        if os.path.islink(path):
            return False, f"{path} 是符號連結，不寫入"
        t = _read(path)
        if t == BLACKLIST_TEXT:
            return True, f"{path} 已存在，內容相同"
        return False, f"{path} 已存在但內容不同，不覆蓋"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    except OSError as e:
        return False, f"無法寫入 {path}：{e}"
    try:
        os.write(fd, BLACKLIST_TEXT.encode())
        os.fchmod(fd, 0o644)
    finally:
        os.close(fd)
    return True, f"已寫入 {path}"


# ---------- 2. 微碼 ----------
def cpuinfo(root=""):
    t = _read(root + "/proc/cpuinfo", 1 << 22) or ""
    info = {"vendor": None, "model": None, "microcode": None, "family": None, "model_id": None, "stepping": None, "hypervisor": False}
    keys = {"vendor_id": "vendor", "model name": "model", "microcode": "microcode", "cpu family": "family", "model": "model_id", "stepping": "stepping"}
    for line in t.splitlines():
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if k in keys and info[keys[k]] is None:
            info[keys[k]] = v[:120]
        if k == "flags" and "hypervisor" in v.split():
            info["hypervisor"] = True
    sys_vendor = (_read(root + "/sys/class/dmi/id/sys_vendor") or "").strip()
    product = (_read(root + "/sys/class/dmi/id/product_name") or "").strip()
    if re.search(r"QEMU|KVM|VMware|Xen|Bochs|VirtualBox|Microsoft Corporation|Amazon EC2|Google|innotek|Parallels|Alibaba|OpenStack|BHYVE", sys_vendor + " " + product, re.I):
        info["hypervisor"] = True
    info["platform"] = (sys_vendor + " " + product).strip()[:120]
    return info


def microcode(root=""):
    """回傳 dict：vendor、revision、virtual、plundervolt（applied 不會出現：軟體無法確認 BIOS 是否鎖住電壓介面）。"""
    c = cpuinfo(root)
    rev = c["microcode"]
    sysrev = (_read(root + "/sys/devices/system/cpu/cpu0/microcode/version") or "").strip()
    if not rev and sysrev:
        rev = sysrev
    r = {"vendor": c["vendor"], "model": c["model"], "revision": rev or None, "virtual": c["hypervisor"], "platform": c["platform"]}
    if c["vendor"] is None:
        r["plundervolt"], r["why"] = "unknown", "讀不到 CPU 廠牌，無法判定"
    elif c["vendor"] != "GenuineIntel":
        r["plundervolt"], r["why"] = "not_applicable", "Plundervolt（INTEL-SA-00289）針對 Intel 處理器"
    elif c["hypervisor"]:
        r["plundervolt"], r["why"] = "unknown", "在虛擬機內，看到的微碼由宿主提供，無法判定宿主是否已套用緩解"
    elif not rev:
        r["plundervolt"], r["why"] = "unknown", "讀不到微碼版本，無法判定"
    else:
        # Intel 的緩解是 BIOS 在開機時鎖住電壓介面；微碼更新只把鎖定狀態納入 SGX 認證。
        # Linux 沒有可靠、且不需讀取 MSR 的方式確認這個鎖，所以只能回報無法判定。
        r["plundervolt"], r["why"] = "unknown", "緩解由 BIOS 鎖定電壓介面，Linux 無法在不讀 MSR 的情況下確認，無法判定；請向硬體廠商確認 BIOS 版本"
    return r


# ---------- 3. ECC / EDAC ----------
def edac(root=""):
    """回傳 (可用, 修正錯誤總數, 明細)。沒有 EDAC 或沒有記憶體控制器時可用為 False。"""
    base = root + "/sys/devices/system/edac/mc"
    mcs = sorted(glob.glob(base + "/mc[0-9]*"))
    if not mcs:
        return False, None, {}
    total, detail = 0, {}
    for mc in mcs:
        t = _read(mc + "/ce_count")
        try:
            n = int((t or "").strip())
        except ValueError:
            continue
        detail[os.path.basename(mc)] = n
        total += n
    if not detail:
        return False, None, {}
    return True, total, detail


class Spike:
    """在 window 秒內修正錯誤增加達 threshold 次就視為暴增。計數器變小（重設）時重新起算。"""
    def __init__(self, window, threshold):
        self.window, self.threshold = window, threshold
        self.samples = []       # (monotonic, count)
        self.alerted_at = None

    def update(self, now, count):
        if self.samples and count < self.samples[-1][1]:
            self.samples = []
        self.samples.append((now, count))
        self.samples = [s for s in self.samples if now - s[0] <= self.window]
        base = min(c for _, c in self.samples)
        delta = count - base
        if delta >= self.threshold:
            if self.alerted_at is not None and now - self.alerted_at < self.window:
                return None
            self.alerted_at = now
            return delta
        return None


# ---------- 4. 異動偵測 ----------
def boot_snapshot(paths=BOOT_FILES, root=""):
    """開機設定檔的內容雜湊。目錄則包含其中的檔案。不跟隨符號連結。"""
    out = {}
    files = []
    for p in paths:
        rp = root + p
        if os.path.isdir(rp) and not os.path.islink(rp):
            try:
                files += sorted(os.path.join(rp, f) for f in os.listdir(rp))
            except OSError:
                pass
        else:
            files.append(rp)
    for f in files[:500]:
        try:
            st = os.lstat(f)
        except OSError:
            out[f[len(root):]] = None
            continue
        if not os.path.isfile(f) or os.path.islink(f):
            out[f[len(root):]] = "not-regular"
            continue
        try:
            fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            h = hashlib.sha256()
            try:
                while True:
                    b = os.read(fd, 65536)
                    if not b:
                        break
                    h.update(b)
            finally:
                os.close(fd)
            out[f[len(root):]] = h.hexdigest()
        except OSError:
            out[f[len(root):]] = "unreadable"
    return out


def boot_changes(before, after):
    return sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))


FAN_ACCESS, FAN_OPEN, FAN_CLOSE_WRITE, FAN_EVENT_ON_CHILD = 0x1, 0x20, 0x8, 0x08000000
FAN_MODIFY = 0x2


class Watch:
    """fanotify 監看：開啟 /dev/cpu/*/msr，以及寫入開機設定。事件放進 queue：(時間, 類型, 路徑, pid)。"""
    def __init__(self, q, boot_paths=BOOT_FILES, root=""):
        self.q, self.root, self.boot_paths = q, root, boot_paths
        self.live, self.marked, self.fd = False, set(), -1
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
        self.fd = self.libc.fanotify_init(0x1 | 0x2, os.O_RDONLY | os.O_LARGEFILE)
        if self.fd < 0:
            return
        self.mark()
        self.live = True
        threading.Thread(target=self._loop, daemon=True).start()

    def _mark(self, path, mask):
        if path in self.marked or not os.path.exists(path):
            return
        if self.libc.fanotify_mark(self.fd, 1, mask, -100, os.fsencode(path)) == 0:
            self.marked.add(path)

    def mark(self):
        if self.fd < 0:
            return
        for d in msr_devices(self.root):
            self._mark(self.root + d, FAN_OPEN | FAN_ACCESS)
        for p in self.boot_paths:
            rp = self.root + p
            parent = os.path.dirname(rp)
            self._mark(parent, FAN_CLOSE_WRITE | FAN_MODIFY | FAN_EVENT_ON_CHILD)
            if os.path.isdir(rp) and not os.path.islink(rp):
                self._mark(rp, FAN_CLOSE_WRITE | FAN_MODIFY | FAN_EVENT_ON_CHILD)

    def _loop(self):
        while True:
            select.select([self.fd], [], [], 5)
            try:
                buf = os.read(self.fd, 65536)
            except OSError:
                continue
            i = 0
            while i + 24 <= len(buf):
                ln, _, _, _, mask, fd, pid = struct.unpack_from("=IBBHQii", buf, i)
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
                if pid == os.getpid() or not path:
                    continue
                try:
                    if MSR_DEV.match(path) and mask & (FAN_OPEN | FAN_ACCESS):
                        self.q.put_nowait((time.time(), "msr_access", path, pid))
                    elif mask & (FAN_CLOSE_WRITE | FAN_MODIFY) and self._is_boot(path):
                        self.q.put_nowait((time.time(), "boot_write", path, pid))
                except Exception:
                    pass          # 佇列滿了就丟棄，雜湊比對仍會發現開機設定改變

    def _is_boot(self, path):
        for p in self.boot_paths:
            rp = self.root + p
            if path == rp or path.startswith(rp.rstrip("/") + "/"):
                return True
        return False


def msr_command(argv, comm=""):
    """程序是否在載入 msr 模組。"""
    args = [os.path.basename(a) for a in argv]
    if not args:
        return False
    exe = args[0]
    if exe == "modprobe" and any(a in ("-r", "--remove") for a in argv[1:]):
        return False       # 卸載不是載入
    if exe in ("modprobe", "insmod") or comm in ("modprobe", "insmod"):
        for a in argv[1:]:
            b = os.path.basename(a)
            if b == "msr" or b.startswith("msr.ko"):
                return True
    return False


def msr_fd_holders(root=""):
    """掃描 /proc/*/fd，找出目前開著 /dev/cpu/*/msr 的程序。
    這台核心的 fanotify 不會對字元裝置送出開啟事件（實測），所以改用輪詢。短於輪詢間隔的開啟可能漏掉。"""
    out = []
    try:
        pids = [p for p in os.listdir(root + "/proc") if p.isdigit()]
    except OSError:
        return out
    me = os.getpid()
    for p in pids:
        if int(p) == me:
            continue
        d = f"{root}/proc/{p}/fd"
        try:
            fds = os.listdir(d)
        except OSError:
            continue
        for f in fds[:4096]:
            try:
                tgt = os.readlink(os.path.join(d, f))
            except OSError:
                continue
            if MSR_DEV.match(tgt):
                out.append((int(p), tgt))
                break
    return out


# ---------- lockdown 開機參數（選用） ----------
LOCKDOWN_DROPIN = "/etc/default/grub.d/zz-charter-shield-lockdown.cfg"
LOCKDOWN_TEXT = '# 由 charter-shield hardware --harden --lockdown 寫入：開機時啟用核心 lockdown=integrity\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lockdown=integrity"\n'


def lockdown_configured(root=""):
    """開機設定裡是否已有 lockdown=integrity 或 confidentiality。回傳 (bool, 來源)。"""
    files = [root + "/etc/default/grub"] + sorted(glob.glob(root + "/etc/default/grub.d/*.cfg")) + [root + "/etc/kernel/cmdline"]
    for f in files:
        t = _read(f, 1 << 20)
        if t and re.search(r"lockdown=(integrity|confidentiality)\b", t):
            return True, f[len(root):]
    return False, ""


def lockdown_step(dropin=LOCKDOWN_DROPIN, root="", update=True):
    """寫入 grub.d 片段並執行 update-grub。不修改既有檔案；已設定時不重複加入。回傳 (成功, 訊息清單)。"""
    import subprocess
    msgs = []
    have, src = lockdown_configured(root)
    if have:
        return True, [f"開機設定已包含 lockdown（{src}），不重複加入"]
    path = root + dropin
    if os.path.lexists(path):
        return False, [f"{path} 已存在，不覆蓋"]
    if not os.path.isdir(os.path.dirname(path)):
        return False, [f"{os.path.dirname(dropin)} 不存在，這個系統可能不用 grub，請自行在開機參數加入 lockdown=integrity"]
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        try:
            os.write(fd, LOCKDOWN_TEXT.encode()); os.fchmod(fd, 0o644)
        finally:
            os.close(fd)
    except OSError as e:
        return False, [f"無法寫入 {path}：{e}"]
    msgs.append(f"已寫入 {dropin}")
    if update:
        exe = shutil.which("update-grub")
        if not exe:
            msgs.append("找不到 update-grub，請自行更新開機設定")
            return False, msgs
        r = subprocess.run([exe], capture_output=True, text=True, timeout=300)
        if r.returncode:
            msgs.append("update-grub 失敗：" + (r.stderr or r.stdout).strip()[-300:])
            return False, msgs
        msgs.append("已執行 update-grub")
    msgs.append("重新開機後生效。開機設定的變更會被硬體防線記錄並提出 review_hardware 審批。")
    return True, msgs
