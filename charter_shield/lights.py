"""附則：六位元燈號。改寫自 Messiahs APPENDIX-6BIT.md 與 gate/appendix6.py（© 2026 陳嗣傑）。
密碼子與轉譯只作顯示。"""

BASES = {(1, 1): "A", (0, 0): "T", (1, 0): "G", (0, 1): "C"}
NAMES = ("誠實", "認錯", "同一標準", "不越界", "契約", "批准")
_AA = "FFLLSSSSYY**CC*WLLLLPPPPHHQQRRRRIIIMTTTTNNKKSSRRVVVVAAAADDEEGGGG"
CODE = {a + b + c: _AA[16 * i + 4 * j + k] for i, a in enumerate("TCAG") for j, b in enumerate("TCAG") for k, c in enumerate("TCAG")}

# 各區域的必需位
REQUIRED = {"web": (4,), "login": (1, 4), "admin": (4, 6)}
MASKS = {a: sum(1 << (i - 1) for i in b) for a, b in REQUIRED.items()}

# 偵測規則 -> 位
RULE_BITS = {
    "agent_signature": 1, "forged_ua": 1, "honey_cred": 1,
    "no_backoff": 2,
    "spray_distributed": 3, "tempo_regular": 3, "tempo_sustained": 3,
    "trap_path": 4, "honey_account": 4, "web_probe": 4, "portscan": 4, "slow_portscan": 4,
    "tempo_fast": 5, "robots": 5, "bad_protocol": 5, "web_404": 5, "slow_web_404": 5,
    "spray_single": 5, "bruteforce": 5, "slow_bruteforce": 5, "ultra_slow": 5,
    "success_after_attack": 6, "admin_probe": 6,
}
ONCE = {"tempo_regular", "tempo_sustained"}     # 啟發式規則對同一來源只記一次
PRIORITY = (4, 1, 6, 2, 5, 3)
RULE_BITS["hardware_tamper"] = 4      # 硬體防線：不屬於設定檔中的偵測規則


def clear(v, i):
    if type(i) is not int or not 1 <= i <= 6:
        raise ValueError("位須為 1–6")
    return v & ~(1 << (i - 1))


def codon(v):
    return "".join(BASES[(v >> i & 1, v >> (i + 1) & 1)] for i in (0, 2, 4))


def translate(v):
    return CODE[codon(v)]


def penalty(prior, base, cap):
    return min(cap, base * (2 ** min(prior, 20)))


class Lights:
    """狀態完全由紀錄重建。"""
    def __init__(self):
        self.h = {}          # subject -> [violation dict]

    def apply(self, row):
        e, d = row["event"], row["data"]
        if e == "violation":
            self.h.setdefault(d["subject"], []).append({"n": row["n"], "time": row["time"], **d, "waived": False})
        elif e == "forgotten":
            self.h.pop(d["subject"], None)
        elif e == "waive":
            refs = set(d["refs"])
            for x in self.h.get(d["subject"], []):
                if x["n"] in refs:
                    x["waived"] = True; x["waive_reason"] = d["reason"]

    def active(self, s):
        return [x for x in self.h.get(s, ()) if not x["waived"]]

    def value(self, s):
        v = 63
        for x in self.active(s):
            v = clear(v, x["bit"])
        return v

    def counts(self, s):
        c = {i: 0 for i in range(1, 7)}
        for x in self.active(s):
            c[x["bit"]] += 1
        return c

    def recidivist(self, s):
        c = self.counts(s)
        return max(c.values()) >= 3 or sum(c.values()) >= 5

    def closed(self, s, area):
        if s not in self.h:
            return None
        if self.recidivist(s):
            return "recidivist"
        m = MASKS[area]
        return "mask" if self.value(s) & m != m else None

    def report(self, s):
        v, act = self.value(s), self.active(s)
        return {"subject": s, "v": v, "binary": f"{v:06b}", "codon": codon(v), "aa": translate(v),
                "recidivist": self.recidivist(s), "total": len(act),
                "bits": [{"bit": i, "name": NAMES[i - 1], "on": bool(v >> (i - 1) & 1),
                          "refs": [x["n"] for x in act if x["bit"] == i]} for i in range(1, 7)],
                "access": {a: self.closed(s, a) or "open" for a in REQUIRED},
                "history": self.h.get(s, [])[-50:]}


def pick(dets):
    """同一事件觸發多條規則時，每個來源只記一筆最重的違規。"""
    best = {}
    for d in dets:
        b = RULE_BITS.get(d["rule"])
        if not b or not d.get("src") or d["key"].startswith("warn:"):
            continue
        cur = best.get(d["src"])
        if cur is None or PRIORITY.index(b) < PRIORITY.index(RULE_BITS[cur["rule"]]):
            best[d["src"]] = d
    return best
