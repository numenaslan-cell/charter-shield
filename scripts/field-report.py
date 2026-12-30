#!/usr/bin/env python3
"""把 field-collect 的輸出整理成報告。標示是否為實驗 VM 預演。"""
import argparse
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("collect")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--lab-rehearsal", action="store_true")
    args = ap.parse_args()
    text = Path(args.collect).read_text(encoding="utf-8", errors="replace")
    label = "實驗 VM 預演，不是真實流量現場測試。" if args.lab_rehearsal else "現場收集結果。尚未經獨立檢驗。"
    lines = ["# 憲盾現場測試報告", "", label, ""]
    for key in ("DOCTOR SUMMARY", "OK ", "模式"):
        hits = [ln for ln in text.splitlines() if (ln.startswith("Charter Shield") if key == "模式" else key in ln)]
        if hits:
            lines.append("- " + hits[-1])
    lines += ["", "## 原始收集", "", "```", text.rstrip(), "```", ""]
    Path(args.output).write_text("\n".join(lines), encoding="utf-8")
    print(args.output)

if __name__ == "__main__":
    main()
