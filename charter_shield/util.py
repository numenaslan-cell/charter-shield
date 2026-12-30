"""共用小工具。safe_display、confirm_matches 沿用 Messiahs 的寫法。"""
import hmac, ipaddress, json, os, stat, unicodedata


# 以下隱形字元與同形字處理取自 Messiahs gate/approval_web.py
# 看起來像空白或看不見、但 isprintable() 判為可列印的字元
_BLANK_CHARS = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0}


def _hidden(c):
    o = ord(c)
    return (not c.isprintable() or o in _BLANK_CHARS or 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF
            or unicodedata.category(c) in ("Cf", "Cc", "Zl", "Zp", "Zs") and c != " ")


# 同形字防護（白名單制）：非 ASCII 字元只有下列中日韓文字與常見中文標點照原樣顯示，
# 其餘（西里爾、希臘、帶音標拉丁字母、全形英數、數學字母、組合符號、康熙部首、相容表意字等）
# 一律寫成跳脫碼並警示。逐一列舉同形字容易漏，所以改列「可照常顯示」的範圍。
_PLAIN_RANGES = (
    (0x3001, 0x3003), (0x3005, 0x3011), (0x3014, 0x301C),   # 、。々〇「」『』【】〔〕〜
    (0x3041, 0x3096), (0x309D, 0x309F),                     # 平假名
    (0x30A1, 0x30FE), (0x3105, 0x312F),                     # 片假名、注音
    (0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0x20000, 0x2A6DF), (0x2A700, 0x2EBEF), (0x30000, 0x323AF),   # 漢字
    (0xAC00, 0xD7A3),                                       # 韓文音節
)
_PLAIN_CHARS = set("，：；！？（）［］｛｝～　…—–·‧‘’“”©→≤≥×／｜")


def _confusable(c):
    """非 ASCII 且不在照常顯示範圍內的字元（可能冒充 ASCII 或其他字）。"""
    o = ord(c)
    if o < 128 or c in _PLAIN_CHARS:
        return False
    return not any(lo <= o <= hi for lo, hi in _PLAIN_RANGES)


def has_confusable(s):
    return any(_confusable(c) and not _hidden(c) for c in str(s))


CONFUSABLE_WARNING = "注意：含非 ASCII 字元，可能與英數字外觀相同（同形字），已寫成跳脫碼（例如 \\u0430 是西里爾字母），請確認這是你認得的對象。"


def _esc(c):
    o = ord(c)
    return f"\\u{o:04x}" if o <= 0xFFFF else f"\\U{o:08x}"


def confirm_text(raw):
    """終端機與網頁共用的確認字串：把看不見的字元寫成看得見的跳脫碼，用戶照畫面輸入。
    頭尾空白、連續空白、控制與隱形字元都轉成 \\uXXXX；反斜線寫成兩個，避免與跳脫碼混淆。
    可能冒充其他字的非 ASCII 字元（見 _confusable）也轉成跳脫碼；中日韓文字照常顯示。
    結果不會以空白開頭或結尾，所以終端機去掉整行頭尾空白也不影響比對。"""
    s = str(raw)
    out = []
    for i, c in enumerate(s):
        if c == "\\":
            out.append("\\\\")
        elif c == " ":
            edge = i == 0 or i == len(s) - 1 or s[i - 1] == " " or s[i + 1] == " "
            out.append(_esc(c) if edge else c)
        elif _hidden(c) or _confusable(c):
            out.append(_esc(c))
        else:
            out.append(c)
    return "".join(out)


def safe_display(s, limit=500):
    """轉義不可列印、隱形、控制與可能的同形字元，避免攻擊者控制的字串欺騙審批畫面。"""
    s = str(s)
    cut = len(s) > limit
    out = "".join(_esc(c) if _hidden(c) or _confusable(c) else c for c in s[:limit])
    return out + ("…" if cut else "")


def clean_str(s):
    """去掉無法編碼成 UTF-8 的孤立代理字元。"""
    return s.encode("utf-8", "replace").decode("utf-8") if isinstance(s, str) else s


def cap(d, limit):
    """字典超過上限時淘汰最舊的一成。"""
    if len(d) > limit:
        for k in list(d)[:len(d) - limit + limit // 10]:
            del d[k]
        return True
    return False


def confirm_matches(given, expected):
    """逐字比對：不去空白、不改大小寫、不正規化。"""
    if not isinstance(given, str) or not isinstance(expected, str):
        return False
    return hmac.compare_digest(given.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass"))


def strict_json(raw):
    def no_dup(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError("重複的鍵：" + k)
            d[k] = v
        return d

    def bad(x):
        raise ValueError("不允許的數值：" + x)
    return json.loads(raw, object_pairs_hook=no_dup, parse_constant=bad)


def read_private(path, max_bytes=1 << 20):
    """同一 fd 檢查並讀取：一般檔案、非連結、屬於自己、群組與他人無權限。"""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"{path} 不是一般檔案")
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise PermissionError(f"{path} 必須屬於目前帳號且權限為 0600")
        if st.st_size > max_bytes:
            raise PermissionError(f"{path} 過大")
        return os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)


def write_all(fd, data):
    while data:
        n = os.write(fd, data)
        data = data[n:]


def norm_ip(s):
    s = str(s).strip()
    if "%" in s:
        raise ValueError("不接受帶介面範圍的位址")
    ip = ipaddress.ip_address(s)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def in_nets(ip, nets):
    a = ipaddress.ip_address(ip)
    return any(a.version == n.version and a in n for n in nets)


def subject_key(ip, v6_prefix=64):
    """依設定將 IPv6 來源正規化為 /v6_prefix 網段；IPv4 維持單一位址。"""
    s = str(ip).strip()
    if "%" in s:
        raise ValueError("不接受帶介面範圍的位址")
    if "/" in s:
        net = ipaddress.ip_network(s, strict=False)
        if net.version == 6 and net.network_address.ipv4_mapped:
            return str(net.network_address.ipv4_mapped)
        return str(net)
    addr = ipaddress.ip_address(s)
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.version == 6 and 16 <= int(v6_prefix) < 128:
        return str(ipaddress.ip_network(f"{addr}/{int(v6_prefix)}", strict=False))
    return str(addr)


def ip_matches(ip, target):
    """比對單一 IP 是否等於 target 或落在 target 網段內。"""
    try:
        a = ipaddress.ip_address(norm_ip(ip))
        if "/" in str(target):
            net = ipaddress.ip_network(target, strict=False)
            return a.version == net.version and a in net
        b = ipaddress.ip_address(norm_ip(target))
        return a == b
    except ValueError:
        return False
