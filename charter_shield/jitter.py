"""每台安裝獨立的門檻隨機偏移（v0.7.0）。

從本機私密種子以 HMAC-SHA256 決定性衍生各規則門檻與視窗的有限偏移（預設 ±20%），
讓攻擊者無法精準貼著公開預設值下方試探。
啟動紀錄與 doctor 只輸出衍生結果的雜湊指紋，絕不輸出種子或實際門檻值。
"""
import copy, hashlib, hmac, json, os, secrets
from pathlib import Path
from .util import read_private, write_all

_JITTER_PARAMS = {
    "spray_single": (("min_users", 2, 100), ("window", 10, 86400)),
    "ssh_brute": (("failures", 2, 100), ("window", 10, 86400)),
    "portscan": (("min_ports", 3, 500), ("window", 10, 3600)),
    "slow_portscan": (("min_ports", 3, 500), ("window", 60, 86400)),
    "web_404": (("min_paths", 3, 500), ("window", 10, 3600)),
    "slow_web_404": (("min_paths", 5, 1000), ("window", 60, 86400)),
    "web_probe": (("hits", 2, 100), ("window", 10, 3600)),
    "tempo_fast": (("min_events", 10, 5000), ("window", 5, 600)),
    "tempo_regular": (("min_events", 10, 500),),
    "spray_distributed": (("min_sources", 3, 1000), ("window", 10, 86400)),
    "slow_spray": (("min_users", 3, 500), ("window", 60, 86400)),
    "ultra_slow": (("min_failures", 3, 500), ("window", 300, 604800)),
}


def load_or_create_seed(cfg, state_dir, create=True):
    jc = cfg.get("jitter", {})
    explicit = jc.get("seed", "")
    if explicit:
        return explicit.encode("utf-8")
    p = Path(jc.get("seed_file") or (Path(state_dir) / "jitter.key"))
    if os.path.lexists(p):
        raw = read_private(p, 4096)
        if len(raw) < 16:
            raise ValueError("jitter 種子檔過短")
        return raw
    if not create:
        return None
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    raw = secrets.token_bytes(32)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        write_all(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    return raw


def _offset_val(seed, key, base, pct, lo, hi):
    d = hmac.new(seed, key.encode("utf-8"), hashlib.sha256).digest()
    # 將前 8 bytes 映射到 [-pct, +pct]
    u = int.from_bytes(d[:8], "big") / float((1 << 64) - 1)
    factor = 1.0 + (u * 2.0 - 1.0) * pct
    if isinstance(base, int) and not isinstance(base, bool):
        v = int(round(base * factor))
        return max(lo, min(hi, v))
    v = round(base * factor, 4)
    return max(float(lo), min(float(hi), v))


def apply_jitter(cfg, state_dir, create=True):
    """回傳 (套用偏移後的設定複本, 公開雜湊指紋)；停用時回傳 (原設定複本, "")。"""
    out = copy.deepcopy(cfg)
    jc = out.get("jitter", {})
    if not jc.get("enabled"):
        return out, ""
    pct = float(jc.get("max_pct", 0.20))
    if not 0.0 < pct <= 0.50:
        raise ValueError("jitter.max_pct 必須介於 0 與 0.50 之間")
    seed = load_or_create_seed(out, state_dir, create=create)
    if seed is None:
        return out, ""
    derived = {}
    rules = out.get("rules", {})
    for rname, params in _JITTER_PARAMS.items():
        rc = rules.get(rname)
        if not isinstance(rc, dict):
            continue
        for pname, lo, hi in params:
            if pname in rc and isinstance(rc[pname], (int, float)) and not isinstance(rc[pname], bool):
                k = f"{rname}:{pname}"
                nv = _offset_val(seed, k, rc[pname], pct, lo, hi)
                rc[pname] = nv
                derived[k] = nv
    fp = hashlib.sha256(json.dumps(derived, sort_keys=True).encode("utf-8")).hexdigest()[:16]
    return out, fp


def jitter_doctor(cfg, state_dir, say):
    jc = cfg.get("jitter", {})
    if not jc.get("enabled"):
        say("WARN", "門檻隨機偏移（jitter）未啟用：攻擊者可依公開預設門檻貼著下方試探")
        return
    try:
        _, fp = apply_jitter(cfg, state_dir, create=False)
    except Exception as e:
        say("FAIL", f"門檻隨機偏移設定錯誤：{e}")
        return
    if not fp:
        say("WARN", "門檻隨機偏移已啟用，但種子檔尚未建立（啟動 daemon 後將自動產生）")
    else:
        say("PASS", f"門檻隨機偏移已啟用（±{int(round(float(jc.get('max_pct', 0.20)) * 100))}%，雜湊 {fp}）")
