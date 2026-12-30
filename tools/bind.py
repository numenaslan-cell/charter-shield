#!/usr/bin/env python3
"""開發用：重算 CONSTITUTION.md 附錄的雜湊表。"""
import sys
from pathlib import Path
root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root))
from charter_shield.integrity import MARK, bound_files, sha
doc = root / "CONSTITUTION.md"
t = doc.read_text(encoding="utf-8")
head = t[:t.index(MARK)]
rows = "".join(f"| `{f}` | `{sha(root / f)}` |\n" for f in bound_files(root))
doc.write_text(head + MARK + "\n\n| 路徑 | SHA-256 |\n|---|---|\n" + rows, encoding="utf-8")
