"""規則文件與程式碼的雜湊綁定（同 Messiahs：附錄表格列出每個執行檔的 SHA-256）。
另外在安裝時把 CONSTITUTION.md 本身的 SHA-256 釘在 /etc/charter-shield/，文件被改也查得出來。"""
import hashlib, re
from pathlib import Path
from .config import ROOT

MARK = "\n## 附錄：執行代碼"


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def bound_files(root=ROOT):
    root = Path(root)
    fs = [str(p.relative_to(root)) for p in sorted((root / "charter_shield").glob("*.py"))]
    fs += [str(p.relative_to(root)) for p in sorted((root / "deploy").glob("*")) if p.name != "__pycache__"]
    return fs + ["APPENDIX-6BIT.md", "config/default.json", "install.sh"]


def check(root=ROOT, pin=None):
    """回傳錯誤清單；空清單代表一致。"""
    root, errs = Path(root), []
    doc = root / "CONSTITUTION.md"
    if not doc.is_file():
        return ["找不到 CONSTITUTION.md"]
    try:
        text = doc.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return ["讀不到 CONSTITUTION.md"]
    i = text.find(MARK)
    if i < 0:
        return ["CONSTITUTION.md 缺少附錄"]
    table = dict(re.findall(r"^\| `([^`]+)` \| `([0-9a-f]{64})` \|", text[i:], re.M))
    for f in bound_files(root):
        if f not in table:
            errs.append(f"{f} 沒有列入附錄")
    for f, h in table.items():
        p = root / f
        if ".." in f or f.startswith("/") or p.is_symlink() or not p.is_file():
            errs.append(f"{f} 不存在")
        elif sha(p) != h:
            errs.append(f"{f} 的 SHA-256 與附錄不符")
    if pin is not None:
        try:
            want = Path(pin).read_text().split()[0]
        except (OSError, IndexError, ValueError):
            errs.append(f"讀不到釘選雜湊 {pin}")
        else:
            if want != sha(doc):
                errs.append("CONSTITUTION.md 與安裝時釘選的雜湊不符")
    return errs
