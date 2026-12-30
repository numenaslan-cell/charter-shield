"""HMAC-SHA256 串鏈紀錄（沿用 Messiahs gate.py 的格式：n、time、event、prev、mac）。

另存一個帶 MAC 的錨點檔 anchor，用來發現「停機期間從尾端整筆刪除」。
v0.7.0 支援跨檔案輪替（log.000001.jsonl … log.jsonl），輪替後新檔第一筆延續上一檔最後一筆的 n 與 prev，
verify-log 會跨所有輪替檔驗證整條 HMAC 串鏈。
限制：拿到 root 與金鑰的人可以重寫整條鏈；要防這種情況需把鏈頭送到別台機器。
"""
import fcntl, hashlib, hmac, json, os, re, secrets, stat, time
from datetime import datetime, timezone
from pathlib import Path
from .util import read_private, write_all

_ARCH_RE = re.compile(r"^log\.(\d{6})\.jsonl$")


class LogError(RuntimeError):
    pass


class AuditLog:
    def __init__(self, logdir, create=True, rotate_bytes=0, keep_files=10):
        self.dir = Path(logdir)
        self.log, self.keyfile, self.anchor = self.dir / "log.jsonl", self.dir / "key", self.dir / "anchor"
        self.rotate_bytes = max(0, int(rotate_bytes))
        self.keep_files = max(1, int(keep_files))
        self._rows, self._off, self._hash = [], 0, hashlib.sha256(b"")
        self._arch_sig = ()
        self._lockfd = None
        self._full, self._tail = 0.0, b""
        if os.path.lexists(self.dir):
            st = os.lstat(self.dir)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
                raise LogError("紀錄目錄必須屬於目前帳號，且他人不可寫")
        if create:
            self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._lockfd = os.open(self.dir / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(self._lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise LogError("另一個程序正在寫這份紀錄")
            if not os.path.lexists(self.keyfile):
                if self.log.exists() or self._archives():
                    raise LogError("金鑰遺失，停止")
                fd = os.open(self.keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                write_all(fd, secrets.token_bytes(32)); os.fsync(fd); os.close(fd)
        elif not self.keyfile.exists():
            raise LogError("找不到紀錄金鑰")
        self.key = read_private(self.keyfile, 4096)
        if len(self.key) < 32:
            raise LogError("金鑰過短")
        if create and not os.path.lexists(self.anchor) and not os.path.lexists(self.log) and not self._archives():
            self._anchor(0, "")      # 先寫空錨點，第一筆寫到一半當機也救得回來
        self.rows()

    def _archives(self):
        if not self.dir.is_dir():
            return []
        found = []
        for name in os.listdir(self.dir):
            m = _ARCH_RE.match(name)
            if m:
                found.append((int(m.group(1)), self.dir / name))
        found.sort(key=lambda x: x[0])
        return [p for _, p in found]

    def segment_files(self):
        segs = self._archives()
        if os.path.lexists(self.log):
            segs.append(self.log)
        return segs

    def _anchor(self, n, head):
        a = {"n": n, "head": head}
        a["mac"] = self.mac(a)
        tmp = self.dir / "anchor.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            write_all(fd, json.dumps(a).encode()); os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.anchor)

    def close(self):
        if self._lockfd is not None:
            os.close(self._lockfd); self._lockfd = None

    def mac(self, obj):
        return hmac.new(self.key, json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8", "backslashreplace"), hashlib.sha256).hexdigest()

    def _read_raw(self, path):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return b""
        except OSError as e:
            raise LogError(f"無法讀取紀錄：{e}")
        with os.fdopen(fd, "rb") as f:
            return f.read()

    def _verify_segment(self, data, start_n, prev):
        if data and not data.endswith(b"\n"):
            raise LogError("紀錄末尾不完整（可能是寫入中斷電），停止；請人工檢查後移除不完整的最後一行")
        added = []
        for line in data.split(b"\n")[:-1]:
            n = start_n + len(added) + 1
            try:
                r = json.loads(line.decode("utf-8"))
                m = r.pop("mac")
                ok = r["prev"] == prev and r["n"] == n and hmac.compare_digest(self.mac(r), m)
            except Exception:
                ok = False
            if not ok:
                raise LogError(f"第 {n} 筆紀錄驗證失敗（遭改動），停止")
            prev = m
            added.append({**r, "mac": m})
        return added, prev

    def rows(self):
        archs = self._archives()
        arch_sig = tuple((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in archs)
        if arch_sig != self._arch_sig:
            # 完整重驗所有輪替檔 + 目前 log.jsonl
            all_rows = []
            prev = ""
            for p in archs:
                raw = self._read_raw(p)
                added, prev = self._verify_segment(raw, len(all_rows), prev)
                all_rows.extend(added)
            data = self._read_raw(self.log)
            added, prev = self._verify_segment(data, len(all_rows), prev)
            all_rows.extend(added)
            self._rows = all_rows
            self._arch_sig = arch_sig
            self._hash = hashlib.sha256(data)
            self._off = len(data)
            self._full, self._tail = time.monotonic(), data[-128:]
            self._check_anchor()
            return self._rows

        data = self._read_raw(self.log)
        if len(data) < self._off:
            raise LogError("紀錄遭截斷，停止")
        if self._off and hashlib.sha256(data[:self._off]).digest() != self._hash.digest():
            raise LogError("紀錄遭改動，停止")
        new = data[self._off:]
        prev = self._rows[-1]["mac"] if self._rows else ""
        added, _ = self._verify_segment(new, len(self._rows), prev)
        self._rows.extend(added)
        self._hash.update(new)
        self._off = len(data)
        self._full, self._tail = time.monotonic(), data[-128:]
        self._check_anchor()
        return self._rows

    def cached(self):
        """寫入前的快速檢查：長度與最後一段內容；每 60 秒完整重驗一次。"""
        if time.monotonic() - self._full > 60:
            self._arch_sig = ()
            return self.rows()
        if not self._off:
            return self.rows()
        try:
            fd = os.open(self.log, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            raise LogError("紀錄遺失，停止")
        try:
            size = os.fstat(fd).st_size
            tail = os.pread(fd, len(self._tail), self._off - len(self._tail))
        finally:
            os.close(fd)
        if size < self._off:
            raise LogError("紀錄遭截斷，停止")
        if tail != self._tail:
            raise LogError("紀錄遭改動，停止")
        if size > self._off:
            return self.rows()
        self._check_anchor()
        return self._rows

    def _check_anchor(self):
        if not self.anchor.exists():
            if self._rows:
                raise LogError("錨點檔遺失，停止")
            return
        try:
            a = json.loads(self.anchor.read_text())
            m = a.pop("mac")
            ok = hmac.compare_digest(self.mac(a), m)
        except Exception:
            ok = False
        if not ok:
            raise LogError("錨點檔遭改動，停止")
        n = a["n"]
        if n > len(self._rows) or (n and self._rows[n - 1]["mac"] != a["head"]):
            raise LogError("紀錄比錨點短或不符（尾端遭刪除），停止")

    def rotate(self):
        """將目前的 log.jsonl 原子輪替為 log.NNNNNN.jsonl，保留完整 HMAC 串鏈。"""
        if self._lockfd is None:
            raise LogError("唯讀模式")
        self.cached()
        if not self.log.exists() or self.log.stat().st_size == 0:
            return None
        archs = self._archives()
        next_idx = (int(_ARCH_RE.match(archs[-1].name).group(1)) + 1) if archs else 1
        dst = self.dir / f"log.{next_idx:06d}.jsonl"
        os.replace(self.log, dst)
        # fsync 目錄確保檔名異動落盤
        dfd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        self._off = 0
        self._hash = hashlib.sha256(b"")
        self._tail = b""
        self._arch_sig = tuple((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in self._archives())
        return dst

    def write(self, event, **info):
        if self._lockfd is None:
            raise LogError("唯讀模式")
        rows = self.cached()
        if self.rotate_bytes and self._off >= self.rotate_bytes:
            self.rotate()
        r = {"n": len(rows) + 1, "time": datetime.now(timezone.utc).isoformat(), "event": event,
             "prev": rows[-1]["mac"] if rows else "", "data": info}
        r["mac"] = self.mac(r)
        payload = (json.dumps(r, ensure_ascii=False) + "\n").encode("utf-8", "backslashreplace")
        r = json.loads(payload)
        fd = os.open(self.log, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            write_all(fd, payload); os.fsync(fd)
        finally:
            os.close(fd)
        self._anchor(r["n"], r["mac"])
        self._rows.append(r)
        self._off += len(payload)
        self._tail = (self._tail + payload)[-128:]
        self._hash.update(payload)
        return r
