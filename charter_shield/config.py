"""設定檔：預設值在 config/default.json（受雜湊綁定），管理者在 /etc/charter-shield/config.json 覆寫。
分級界線寫死在程式裡，設定檔不能把高風險動作改成自動。"""
import copy, ipaddress, json, os, re
from pathlib import Path
from .util import read_private, strict_json

ROOT = Path(__file__).resolve().parent.parent
AUTO_ACTIONS = ("log", "rate_limit", "temp_ban", "hold", "guard_account")
HIGH_RISK = ("perm_ban", "block_subnet", "kill_process", "lock_account", "cut_egress",
             "purge", "egress_on", "egress_enable", "egress_off", "egress_allow", "egress_deny",
             "review_hardware", "ssh_keys_only")
MAX_TEMP_BAN = 86400
HOST_RULES = ("web_spawn", "reverse_shell", "web_outbound", "tunnel", "webshell_file")
# 每條規則能提出哪些高風險動作（取決於它手上有什麼目標）
ALLOWED_PROPOSALS = {
    "spray_distributed": ("block_subnet",),
    "success_after_attack": ("lock_account", "perm_ban"),
    "web_spawn": ("kill_process", "cut_egress"),
    "web_outbound": ("cut_egress",),
    "tunnel": ("kill_process",),
    "reverse_shell": ("kill_process", "cut_egress"),
    "spray_cadence": (),
    "account_guard": (),
    **{k: () for k in ("no_backoff", "robots", "bad_protocol", "admin_probe")},
    "webshell_file": ("cut_egress",),
}


class ConfigError(ValueError):
    pass


def defaults():
    return strict_json((ROOT / "config" / "default.json").read_text(encoding="utf-8"))


def _merge(base, over, path=""):
    if not isinstance(over, dict):
        raise ConfigError(f"{path or '設定'} 必須是物件")
    for k, v in over.items():
        p = f"{path}.{k}" if path else k
        if k not in base:
            raise ConfigError(f"未知的設定：{p}")
        b = base[k]
        if isinstance(b, dict):
            _merge(b, v, p)
            continue
        if isinstance(b, bool):
            ok = isinstance(v, bool)
        elif isinstance(b, (int, float)):
            ok = isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v <= 1e9
        elif isinstance(b, list):
            ok = isinstance(v, list) and all(isinstance(x, str) for x in v)
        else:
            ok = isinstance(v, str)
        if not ok:
            raise ConfigError(f"{p} 的值不合法")
        base[k] = v
    return base


def validate(cfg):
    if cfg["mode"] not in ("enforce", "monitor"):
        raise ConfigError("mode 只能是 enforce 或 monitor")
    for n in cfg["admin_allowlist"] + cfg["rules"]["web_outbound"]["allow"]:
        try:
            net = ipaddress.ip_network(n, strict=False)
        except ValueError:
            raise ConfigError(f"不合法的位址：{n}")
        if "%" in n or (net.version == 6 and net.network_address.ipv4_mapped):
            raise ConfigError(f"{n}：請改寫成一般 IPv4 或不帶介面範圍的 IPv6，否則永遠比對不到")
    if cfg["mode"] == "enforce" and not cfg["admin_allowlist"]:
        raise ConfigError("enforce 模式必須先設定 admin_allowlist，避免把管理者鎖在外面")
    if cfg["sources"]["ssh"] not in ("journald", "file", "off"):
        raise ConfigError("sources.ssh 只能是 journald、file 或 off")
    r = cfg["response"]
    if max(r[k] for k in ("temp_ban_seconds", "rate_limit_seconds", "hold_seconds", "guard_seconds")) > MAX_TEMP_BAN:
        raise ConfigError(f"自動處置最長 {MAX_TEMP_BAN} 秒；更久請走永久封鎖審批")
    if not 8 <= r["min_subnet_prefix_v4"] <= 32 or not 16 <= r["min_subnet_prefix_v6"] <= 128:
        raise ConfigError("網段下限不合理")
    for name, rule in cfg["rules"].items():
        if rule["action"] not in AUTO_ACTIONS:
            raise ConfigError(f"{name}.action={rule['action']} 不是可自動執行的動作")
        if (rule["action"] == "guard_account") != (name == "account_guard") and rule["action"] != "log":
            raise ConfigError(f"{name}.action={rule['action']} 不適用")
        if name == "spray_cadence" and rule["action"] != "log":
            raise ConfigError("spray_cadence 只能記錄")
        if name in HOST_RULES and rule["action"] != "log":
            raise ConfigError(f"{name} 是主機端規則，自動處置只能是 log")
        for key in ("propose", "also_propose"):
            p = rule.get(key, "")
            if p and p not in ALLOWED_PROPOSALS.get(name, ("perm_ban",)):
                raise ConfigError(f"{name}.{key}={p} 不適用")
    g = cfg["rules"]["lockout_guard"]
    if g["trigger_failures"] >= g["assumed_lockout"]:
        raise ConfigError("lockout_guard.trigger_failures 必須小於 assumed_lockout，才能搶在鎖帳號之前")
    if not g["trigger_failures"] <= g["ban_failures"] < g["assumed_lockout"]:
        raise ConfigError("lockout_guard.ban_failures 必須介於 trigger_failures 與 assumed_lockout 之間")
    if cfg["lights"]["max_ban_seconds"] > MAX_TEMP_BAN:
        raise ConfigError(f"lights.max_ban_seconds 不得超過 {MAX_TEMP_BAN}")
    h = cfg["hooks"]
    if h["fail_mode"] not in ("open", "closed"):
        raise ConfigError("hooks.fail_mode 只能是 open 或 closed")
    if h["http_listen"] and not re.fullmatch(r"127\.0\.0\.1:\d{2,5}", h["http_listen"]):
        raise ConfigError("hooks.http_listen 只能綁 127.0.0.1")
    for p in h["admin_prefixes"] + h["login_prefixes"] + cfg["deception"]["trap_paths"] + cfg["rules"]["robots"]["disallow"]:
        if not p.startswith("/") or p == "/":
            raise ConfigError(f"路徑前綴不合法：{p}")
    d = cfg["deception"]
    if d["bait_path"] and not any(d["bait_path"].startswith(t) for t in d["trap_paths"]):
        raise ConfigError("deception.bait_path 必須在陷阱路徑底下")
    for a in d["honey_accounts"]:
        if a in cfg["protected_accounts"] or a == "root":
            raise ConfigError("誘餌帳號不能是管理帳號")
    for cl in cfg["rules"]["forged_ua"]["claims"]:
        ua, _, nets = cl.partition("=")
        if not ua or not nets:
            raise ConfigError("forged_ua.claims 格式為 'googlebot=66.249.64.0/19,2001:4860::/32'")
        for n in nets.split(","):
            try:
                ipaddress.ip_network(n, strict=False)
            except ValueError:
                raise ConfigError(f"不合法的位址：{n}")
    s = cfg["shielding"]
    if s["storm"]["seconds"] > MAX_TEMP_BAN or s["ssh_strict"]["hold_seconds"] > MAX_TEMP_BAN:
        raise ConfigError(f"自動處置最長 {MAX_TEMP_BAN} 秒")
    for p in s["ssh_meter"]["ports"] + cfg["egress"]["local_block_ports"]:
        if not re.fullmatch(r"[0-9]{1,5}", p) or not 0 < int(p) < 65536:
            raise ConfigError(f"不合法的埠：{p}")
    for p in cfg["egress"]["extra_block_sockets"]:
        if not re.fullmatch(r"/[\w./*-]+", p) or ".." in p:
            raise ConfigError(f"不合法的 socket 路徑：{p}")
    for c in h["callbacks"]:
        if not re.fullmatch(r"http://127\.0\.0\.1:\d{2,5}/[\w./-]*", c):
            raise ConfigError("hooks.callbacks 只能是 http://127.0.0.1:埠/路徑")
    for a in cfg["protected_accounts"] + cfg["host"]["web_accounts"]:
        if not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", a):
            raise ConfigError(f"不合法的帳號：{a}")
    for p in cfg["host"]["web_roots"]:
        if not p.startswith("/") or os.path.normpath(p) == "/" or ".." in p.split("/"):
            raise ConfigError(f"不合法的網站目錄：{p}")
    for p in cfg["hardware"]["boot_paths"]:
        if not re.fullmatch(r"/[\w./-]{1,200}", p) or ".." in p.split("/"):
            raise ConfigError(f"hardware.boot_paths 路徑不合法：{p}")
    pm = cfg["hardware"]["perfmon"]
    if pm["min_miss_ratio"] > 1:
        raise ConfigError("hardware.perfmon.min_miss_ratio 必須在 0 與 1 之間")
    if pm["samples"] < 1 or pm["max_processes"] > 4096:
        raise ConfigError("hardware.perfmon.samples 至少 1，max_processes 最多 4096")
    if cfg["rules"]["tempo_sustained"]["window"] < 10:
        raise ConfigError("tempo_sustained.window 至少 10 秒")
    pr = cfg["proxy"]
    if pr["enforce_at"] not in ("hook", "both"):
        raise ConfigError("proxy.enforce_at 只能是 hook 或 both")
    for hname in pr["headers"]:
        if hname not in ("CF-Connecting-IP", "X-Forwarded-For", "X-Real-IP"):
            raise ConfigError(f"不支援的代理標頭：{hname}")
    for n in pr["trusted_proxies"]:
        try:
            net = ipaddress.ip_network(n, strict=False)
        except ValueError:
            raise ConfigError(f"proxy.trusted_proxies 位址不合法：{n}")
        if "%" in n or (net.version == 6 and net.network_address.ipv4_mapped):
            raise ConfigError(f"proxy.trusted_proxies 不接受帶介面範圍或映射位址：{n}")
        if net.prefixlen == 0:
            raise ConfigError(f"proxy.trusted_proxies 不可包含全網段：{n}")
    cf = pr["cloudflare"]
    if cf["ban_mode"] not in ("block", "managed_challenge", "challenge"):
        raise ConfigError("proxy.cloudflare.ban_mode 只能是 block、managed_challenge 或 challenge")
    if not re.fullmatch(r"[A-Z0-9_]{1,64}", cf["api_token_env"]):
        raise ConfigError("proxy.cloudflare.api_token_env 必須是環境變數名稱")
    for uk in ("ips_v4_url", "ips_v6_url", "api_base_url"):
        u = cf[uk]
        if not (u.startswith("https://") or u.startswith("http://127.0.0.1") or u.startswith("http://[::1]")):
            raise ConfigError(f"proxy.cloudflare.{uk} 必須使用 https://（或本機測試位址）")
    if cf["cache_file"] and (not cf["cache_file"].startswith("/") or ".." in cf["cache_file"].split("/")):
        raise ConfigError("proxy.cloudflare.cache_file 必須是絕對路徑且不可含 ..")
    if not 16 <= int(r["ipv6_prefix"]) <= 128:
        raise ConfigError("response.ipv6_prefix 必須介於 16 與 128 之間")
    if h["http_unix_socket"] and (not h["http_unix_socket"].startswith("/") or ".." in h["http_unix_socket"].split("/")):
        raise ConfigError("hooks.http_unix_socket 必須是絕對路徑且不可含 ..")
    if h["http_group"] and not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", h["http_group"]):
        raise ConfigError("hooks.http_group 群組名稱不合法")
    for u in h["allowed_uids"]:
        if not (u.isascii() and u.isdigit()):
            raise ConfigError("hooks.allowed_uids 必須為數字 UID 字串")
    jt = cfg["jitter"]
    if not 0.0 < float(jt["max_pct"]) <= 0.50:
        raise ConfigError("jitter.max_pct 必須介於 0 與 0.50 之間")
    if jt["seed_file"] and (not jt["seed_file"].startswith("/") or ".." in jt["seed_file"].split("/")):
        raise ConfigError("jitter.seed_file 必須是絕對路徑且不可含 ..")
    ps = cfg["privilege_split"]
    if ps["helper_socket"] and (not ps["helper_socket"].startswith("/") or ".." in ps["helper_socket"].split("/")):
        raise ConfigError("privilege_split.helper_socket 必須是絕對路徑且不可含 ..")
    return cfg


def build(over=None):
    return validate(_merge(copy.deepcopy(defaults()), over or {}))


def load(path):
    if not os.path.exists(path):
        raise ConfigError(f"找不到設定檔 {path}")
    return build(strict_json(read_private(path).decode("utf-8")))
