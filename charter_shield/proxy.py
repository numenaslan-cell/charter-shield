"""受信任反向代理與 Cloudflare 來源 IP 解析、IP 網段快取與選用 API 封鎖。"""
import ipaddress, json, os, re, time, urllib.error, urllib.request
from .util import in_nets, norm_ip, read_private, write_all

VALID_HEADERS = ("CF-Connecting-IP", "X-Forwarded-For", "X-Real-IP")
VALID_BAN_MODES = ("block", "managed_challenge", "challenge")
_ENV_RE = re.compile(r"^[A-Z0-9_]{1,64}$")


class ProxyHeaderError(ValueError):
    """受信任代理送來的轉發標頭格式不合法。"""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def parse_cidr_list(raw):
    nets = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "%" in s:
            raise ValueError(f"不接受帶介面範圍的網段：{s}")
        net = ipaddress.ip_network(s, strict=False)
        if net.version == 6 and net.network_address.ipv4_mapped:
            raise ValueError(f"不接受映射網段：{s}")
        if net.prefixlen == 0:
            raise ValueError(f"拒絕全網段 {s}")
        nets.append(net)
    return nets


class CloudflareCache:
    """快取 Cloudflare 公布的 IPv4/IPv6 網段；更新失敗時沿用上一份有效複本。"""
    def __init__(self, cfg):
        self.v4_url = cfg["ips_v4_url"]
        self.v6_url = cfg["ips_v6_url"]
        self.refresh_seconds = int(cfg["refresh_seconds"])
        self.cache_file = cfg["cache_file"]
        self.nets = []
        self.updated_at = 0.0
        self.last_error = ""
        self.load()

    def load(self):
        if not self.cache_file:
            return False
        try:
            data = json.loads(read_private(self.cache_file, 1 << 20))
            if not isinstance(data, dict):
                raise ValueError("快取格式錯誤")
            v4 = parse_cidr_list("\n".join(data.get("v4", [])))
            v6 = parse_cidr_list("\n".join(data.get("v6", [])))
            if not v4 and not v6:
                raise ValueError("快取為空")
            self.nets = v4 + v6
            self.updated_at = float(data.get("updated_at", 0.0))
            return True
        except FileNotFoundError:
            return False
        except (OSError, ValueError, TypeError) as e:
            self.last_error = str(e)[:200]
            return False

    def _save(self, v4, v6, now):
        if not self.cache_file:
            return
        parent = os.path.dirname(self.cache_file)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        tmp = self.cache_file + ".tmp"
        payload = json.dumps({
            "updated_at": now,
            "v4": [str(n) for n in v4],
            "v6": [str(n) for n in v6],
        }, indent=2).encode("utf-8")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            write_all(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.cache_file)

    def _fetch(self, url):
        req = urllib.request.Request(url, headers={"User-Agent": "charter-shield"})
        with _opener().open(req, timeout=10) as resp:
            if getattr(resp, "status", 200) != 200:
                raise OSError(f"HTTP {resp.status}")
            raw = resp.read(65537)
            if len(raw) > 65536:
                raise ValueError("回應過大")
            return raw.decode("utf-8", "strict")

    def refresh(self, now=None):
        now = time.time() if now is None else now
        try:
            v4 = parse_cidr_list(self._fetch(self.v4_url))
            v6 = parse_cidr_list(self._fetch(self.v6_url))
            if not v4 or not v6:
                raise ValueError("Cloudflare 網段清單為空")
            self.nets = v4 + v6
            self.updated_at = now
            self.last_error = ""
            try:
                self._save(v4, v6, now)
            except OSError as e:
                self.last_error = f"寫入快取失敗：{e}"
            return True, ""
        except (OSError, urllib.error.URLError, ValueError) as e:
            self.last_error = str(e)[:200]
            return False, self.last_error

    def needs_refresh(self, now=None):
        now = time.time() if now is None else now
        return not self.nets or abs(now - self.updated_at) >= self.refresh_seconds

    def is_stale(self, now=None):
        now = time.time() if now is None else now
        return not self.nets or abs(now - self.updated_at) > self.refresh_seconds * 2


class TrustedProxyResolver:
    """只信任設定清單或 Cloudflare 網段內的 TCP 對端所送出的轉發標頭。"""
    def __init__(self, cfg):
        self.cfg = cfg
        self.enabled = bool(cfg.get("enabled", False))
        self.enforce_at = cfg.get("enforce_at", "hook")
        self.headers = list(cfg.get("headers", VALID_HEADERS))
        self.static_nets = [ipaddress.ip_network(n, strict=False) for n in cfg.get("trusted_proxies", [])]
        cf = cfg.get("cloudflare", {})
        self.cf_enabled = bool(cf.get("enabled", False))
        self.cf_cache = CloudflareCache(cf) if self.cf_enabled else None

    def trusted_nets(self):
        return self.static_nets + (self.cf_cache.nets if self.cf_cache else [])

    def is_trusted(self, ip):
        if not self.enabled:
            return False
        try:
            a = norm_ip(ip)
        except ValueError:
            return False
        return in_nets(a, self.trusted_nets())

    def is_cloudflare(self, ip):
        if not (self.enabled and self.cf_cache):
            return False
        try:
            return in_nets(norm_ip(ip), self.cf_cache.nets)
        except ValueError:
            return False

    def overlaps_trusted(self, target):
        if not self.enabled:
            return False
        try:
            net = ipaddress.ip_network(str(target), strict=False)
        except ValueError:
            return False
        return any(n.version == net.version and n.overlaps(net) for n in self.trusted_nets())

    def resolve(self, peer_ip, headers=None):
        """回傳 (client_ip, via_proxy, warning)。
        非受信任對端送出轉發標頭時一律忽略並回報 warning；受信任對端送出畸形標頭時丟出 ProxyHeaderError。"""
        peer = norm_ip(peer_ip)
        if not self.enabled:
            return peer, False, None
        hdrs = {k.lower(): (v or "").strip() for k, v in (headers or {}).items()}
        cf = hdrs.get("cf-connecting-ip", "")
        xff = hdrs.get("x-forwarded-for", "")
        xri = hdrs.get("x-real-ip", "")
        has_any = bool(cf or xff or xri)

        if not self.is_trusted(peer):
            if has_any:
                return peer, False, "untrusted_peer_forwarding_header"
            return peer, False, None

        for hname in self.headers:
            key = hname.lower()
            val = hdrs.get(key, "")
            if not val:
                continue
            if key == "cf-connecting-ip":
                try:
                    ip = norm_ip(val)
                except ValueError as e:
                    raise ProxyHeaderError(f"畸形 CF-Connecting-IP：{val[:64]}") from e
                return ip, True, None
            if key == "x-forwarded-for":
                parts = [p.strip() for p in val.split(",")]
                if not parts or any(not p for p in parts):
                    raise ProxyHeaderError(f"畸形 X-Forwarded-For：{val[:128]}")
                ips = []
                for p in parts:
                    try:
                        ips.append(norm_ip(p))
                    except ValueError as e:
                        raise ProxyHeaderError(f"畸形 X-Forwarded-For 位址：{p[:64]}") from e
                # 由右往左跳過所有受信任代理，取最右側非受信任位址
                for cand in reversed(ips):
                    if not self.is_trusted(cand):
                        return cand, True, None
                return ips[0], True, None
            if key == "x-real-ip":
                try:
                    ip = norm_ip(val)
                except ValueError as e:
                    raise ProxyHeaderError(f"畸形 X-Real-IP：{val[:64]}") from e
                return ip, True, None
        return peer, False, None


class CloudflareAPI:
    """選用 Cloudflare Firewall Access Rules API（預設關閉）。金鑰僅從環境變數讀取。"""
    def __init__(self, cfg):
        self.enabled = bool(cfg.get("api_enabled", False))
        self.token_env = cfg.get("api_token_env", "CLOUDFLARE_API_TOKEN")
        self.zone_id = cfg.get("zone_id", "").strip()
        self.base_url = cfg.get("api_base_url", "https://api.cloudflare.com/client/v4").rstrip("/")
        self.ban_mode = cfg.get("ban_mode", "block")

    def _token(self):
        if not _ENV_RE.fullmatch(self.token_env):
            raise RuntimeError("不合法的環境變數名稱")
        tok = os.environ.get(self.token_env, "").strip()
        if not tok:
            raise RuntimeError(f"未設定環境變數 {self.token_env}")
        return tok

    def ban(self, ip, seconds, note=""):
        if not self.enabled:
            return None
        if not self.zone_id:
            raise RuntimeError("未設定 proxy.cloudflare.zone_id")
        ip = norm_ip(ip)
        tok = self._token()
        target = "ip6" if ":" in ip else "ip"
        body = json.dumps({
            "mode": self.ban_mode,
            "configuration": {"target": target, "value": ip},
            "notes": (note or f"charter-shield temp_ban {int(seconds)}s")[:200],
        }).encode("utf-8")
        url = f"{self.base_url}/zones/{self.zone_id}/firewall/access_rules/rules"
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Authorization": f"Bearer {tok}",
            "Content-Type": "application/json",
            "User-Agent": "charter-shield",
        })
        with _opener().open(req, timeout=5) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", "replace"))
        if not data.get("success"):
            raise RuntimeError(f"Cloudflare API 拒絕：{data.get('errors', [])}")
        return str((data.get("result") or {}).get("id", "")) or None

    def unban(self, rule_id):
        if not self.enabled or not rule_id or not self.zone_id:
            return False
        tok = self._token()
        url = f"{self.base_url}/zones/{self.zone_id}/firewall/access_rules/rules/{rule_id}"
        req = urllib.request.Request(url, method="DELETE", headers={
            "Authorization": f"Bearer {tok}",
            "User-Agent": "charter-shield",
        })
        with _opener().open(req, timeout=5) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", "replace"))
        return bool(data.get("success"))


def proxy_doctor(cfg, say):
    pc = cfg.get("proxy", {})
    if not pc.get("enabled"):
        say("PASS", "反向代理 / CDN 支援未啟用（直連模式）")
        return
    cf = pc.get("cloudflare", {})
    trusted = pc.get("trusted_proxies", [])
    if not trusted and not cf.get("enabled"):
        say("FAIL", "已啟用 proxy，但 trusted_proxies 為空且未啟用 cloudflare")
    else:
        say("PASS", f"已啟用受信任代理模式（靜態網段 {len(trusted)} 筆，Cloudflare={'開' if cf.get('enabled') else '關'}）")
    for idx, entry in enumerate(trusted, 1):
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if net.prefixlen == 0:
                say("FAIL", f"proxy.trusted_proxies 第 {idx} 項不可包含全網段")
        except ValueError:
            say("FAIL", f"proxy.trusted_proxies 第 {idx} 項格式不合法")
    if not cfg.get("hooks", {}).get("http_listen"):
        say("FAIL", "啟用 proxy 時必須啟用 hooks.http_listen，才能在掛勾層封鎖真實用戶端")
    else:
        say("PASS", "proxy 掛勾層封鎖通道已啟用")
    allow_nets = [ipaddress.ip_network(x, strict=False) for x in cfg.get("admin_allowlist", [])]
    t_nets = [ipaddress.ip_network(x, strict=False) for x in trusted]
    if any(a.version == t.version and a.overlaps(t) for a in allow_nets for t in t_nets):
        say("WARN", "admin_allowlist 與 proxy.trusted_proxies 重疊；請勿把代理節點當成管理者白名單")
    if cf.get("enabled"):
        cache = CloudflareCache(cf)
        if not cache.nets:
            say("WARN", f"Cloudflare IP 快取尚未建立或無法讀取（{cf.get('cache_file')}），請執行 charter-shield proxy-refresh")
        elif cache.is_stale():
            say("WARN", f"Cloudflare IP 快取已過期（{len(cache.nets)} 筆），建議更新")
        else:
            say("PASS", f"Cloudflare IP 快取有效（{len(cache.nets)} 筆網段）")
        if cf.get("api_enabled"):
            if not cf.get("zone_id"):
                say("FAIL", "已啟用 Cloudflare API 封鎖但未設定 proxy.cloudflare.zone_id")
            else:
                say("PASS", "已設定 proxy.cloudflare.zone_id")
            has_cred = bool(os.environ.get(cf.get("api_token_env", "CLOUDFLARE_API_TOKEN")))
            if has_cred:
                say("PASS", "已偵測到 Cloudflare API 憑證環境變數")
            else:
                say("WARN", "未偵測到 Cloudflare API 憑證環境變數（Cloudflare API 封鎖將無法執行）")
