"""HMAC-SHA256 串鏈紀錄（沿用 Messiahs gate.py 的格式：n、time、event、prev、mac）。

另存一個帶 MAC 的錨點檔 anchor，用來發現「停機期間從尾端整筆刪除」。
限制：拿到 root 與金鑰的人可以重寫整條鏈；要防這種情況需把鏈頭送到別台機器。
"""
import fcntl, hashlib, hmac, json, os, secrets
from datetime import datetime, timezone
from pathlib import Path
from .util import read_private, write_all


class LogError(RuntimeError):
    pass


class AuditLog:
    def __init__(self, logdir, create=True):
        self.dir = Path(logdir)
        self.log, self.keyfile, self.anchor = self.dir / "log.jsonl", self.dir / "key", self.dir / "anchor"
        self._rows, self._off, self._hash = [], 0, hashlib.sha256(b"").digest()
        self._lockfd = None
        if create:
            self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._lockfd = os.open(self.dir / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(self._lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise LogError("另一個程序正在寫這份紀錄")
            if not os.path.lexists(self.keyfile):
                if self.log.exists():
                    raise LogError("金鑰遺失，停止")
                fd = os.open(self.keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                write_all(fd, secrets.token_bytes(32)); os.fsync(fd); os.close(fd)
        elif not self.keyfile.exists():
            raise LogError("找不到紀錄金鑰")
        self.key = read_private(self.keyfile, 4096)
        if len(self.key) < 32:
            raise LogError("金鑰過短")
        self.rows()

    def close(self):
        if self._lockfd is not None:
            os.close(self._lockfd); self._lockfd = None

    def mac(self, obj):
        return hmac.new(self.key, json.dumps(obj, sort_keys=True, ensure_ascii=False).encode(), hashlib.sha256).hexdigest()

    def rows(self):
        data = self.log.read_bytes() if self.log.exists() else b""
        if len(data) < self._off:
            raise LogError("紀錄遭截斷，停止")
        if self._off and hashlib.sha256(data[:self._off]).digest() != self._hash:
            raise LogError("紀錄遭改動，停止")
        new = data[self._off:]
        if new and not new.endswith(b"\n"):
            raise LogError("紀錄末尾不完整，停止")
        prev = self._rows[-1]["mac"] if self._rows else ""
        added = []
        for line in new.split(b"\n")[:-1]:
            n = len(self._rows) + len(added) + 1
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
        self._rows.extend(added)
        self._off, self._hash = len(data), hashlib.sha256(data).digest()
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

    def write(self, event, **info):
        if self._lockfd is None:
            raise LogError("唯讀模式")
        rows = self.rows()
        r = {"n": len(rows) + 1, "time": datetime.now(timezone.utc).isoformat(), "event": event,
             "prev": rows[-1]["mac"] if rows else "", "data": info}
        r["mac"] = self.mac(r)
        payload = (json.dumps(r, ensure_ascii=False) + "\n").encode()
        fd = os.open(self.log, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            write_all(fd, payload); os.fsync(fd)
        finally:
            os.close(fd)
        a = {"n": r["n"], "head": r["mac"]}
        a["mac"] = self.mac(a)
        tmp = self.dir / "anchor.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        write_all(fd, json.dumps(a).encode()); os.close(fd)
        os.replace(tmp, self.anchor)
        data = self.log.read_bytes()
        self._rows.append(r)
        self._off, self._hash = len(data), hashlib.sha256(data).digest()
        return r
