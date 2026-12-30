"""選用的「可疑程序」監視（預設關閉）：用 perf_event 硬體計數器觀察每個程序的快取未命中。

只作為線索：持續偏高時寫入 HMAC 紀錄 hardware_warn，不做任何自動處置。
沒有 PMU（常見於虛擬機與雲端主機）時回報無法偵測。
"""
import ctypes, os, struct

SYS_PERF_EVENT_OPEN = {"x86_64": 298, "aarch64": 241}
PERF_TYPE_HARDWARE = 0
PERF_COUNT_HW_CACHE_MISSES = 3
PERF_COUNT_HW_CACHE_REFERENCES = 2


class PerfEventAttr(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_uint32), ("size", ctypes.c_uint32), ("config", ctypes.c_uint64),
        ("sample_period", ctypes.c_uint64), ("sample_type", ctypes.c_uint64), ("read_format", ctypes.c_uint64),
        ("flags", ctypes.c_uint64), ("wakeup", ctypes.c_uint32), ("bp_type", ctypes.c_uint32),
        ("bp_addr", ctypes.c_uint64), ("bp_len", ctypes.c_uint64), ("branch_sample_type", ctypes.c_uint64),
        ("sample_regs_user", ctypes.c_uint64), ("sample_stack_user", ctypes.c_uint32),
        ("clockid", ctypes.c_int32), ("sample_regs_intr", ctypes.c_uint64),
        ("aux_watermark", ctypes.c_uint32), ("sample_max_stack", ctypes.c_uint16),
        ("__reserved_2", ctypes.c_uint16), ("aux_sample_size", ctypes.c_uint32), ("__reserved_3", ctypes.c_uint32),
        ("sig_data", ctypes.c_uint64),
    ]


def _machine():
    return os.uname().machine


def open_counter(pid, config):
    nr = SYS_PERF_EVENT_OPEN.get(_machine())
    if nr is None:
        return -1, "unsupported-arch"
    attr = PerfEventAttr()
    attr.type = PERF_TYPE_HARDWARE
    attr.size = ctypes.sizeof(PerfEventAttr)
    attr.config = config
    attr.flags = (1 << 0) | (1 << 5) | (1 << 6)   # disabled | exclude_kernel | exclude_hv
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(nr, ctypes.byref(attr), ctypes.c_int(pid), ctypes.c_int(-1), ctypes.c_int(-1), ctypes.c_ulong(0))
    if fd < 0:
        return -1, os.strerror(ctypes.get_errno())
    return fd, ""


def pmu_available():
    """嘗試對自己開啟 cache-misses 計數器。回傳 (可用, 原因)。"""
    base = "/sys/bus/event_source/devices"
    try:
        names = os.listdir(base)
    except OSError:
        names = []
    if not any(n == "cpu" or n.startswith(("cpu_", "armv")) for n in names):
        return False, "核心沒有註冊 CPU PMU（/sys/bus/event_source/devices 下沒有 cpu）"
    fd, err = open_counter(0, PERF_COUNT_HW_CACHE_MISSES)
    if fd < 0:
        return False, f"perf_event_open 失敗：{err}"
    os.close(fd)
    return True, ""


class ProcCounters:
    """單一程序的 misses 與 references 計數器。"""
    def __init__(self, pid):
        self.pid = pid
        self.fds = []
        for cfg in (PERF_COUNT_HW_CACHE_MISSES, PERF_COUNT_HW_CACHE_REFERENCES):
            fd, err = open_counter(pid, cfg)
            if fd < 0:
                self.close()
                raise OSError(err)
            self.fds.append(fd)
        import fcntl
        for fd in self.fds:
            fcntl.ioctl(fd, 0x2400, 0)   # PERF_EVENT_IOC_ENABLE
        self.last = None

    def read(self):
        vals = []
        for fd in self.fds:
            b = os.read(fd, 8)
            if len(b) != 8:
                raise OSError("short read")
            vals.append(struct.unpack("Q", b)[0])
        return vals

    def delta(self):
        cur = self.read()
        prev, self.last = self.last, cur
        if prev is None:
            return None
        return [max(0, c - p) for c, p in zip(cur, prev)]

    def close(self):
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []


class SuspectTracker:
    """連續 samples 個取樣都超過門檻才算可疑。輸入為假資料也可測試。"""
    def __init__(self, min_misses_per_sec, min_miss_ratio, samples):
        self.min_rate, self.min_ratio, self.need = min_misses_per_sec, min_miss_ratio, samples
        self.streak = {}
        self.alerted = set()

    def update(self, key, misses, refs, seconds):
        if seconds <= 0:
            return None
        rate = misses / seconds
        ratio = misses / refs if refs > 0 else 0.0
        if rate >= self.min_rate and ratio >= self.min_ratio:
            self.streak[key] = self.streak.get(key, 0) + 1
        else:
            self.streak[key] = 0
            self.alerted.discard(key)
        if self.streak[key] >= self.need and key not in self.alerted:
            self.alerted.add(key)
            return {"misses_per_sec": round(rate, 1), "miss_ratio": round(ratio, 4), "samples": self.streak[key]}
        return None

    def forget(self, alive):
        for d in (self.streak,):
            for k in [k for k in d if k not in alive]:
                del d[k]
        self.alerted = {k for k in self.alerted if k in alive}
