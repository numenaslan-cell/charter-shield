"""共用小工具。safe_display、confirm_matches 沿用 Messiahs 的寫法。"""
import hmac, ipaddress, json, os, stat


def safe_display(s, limit=500):
    """轉義不可列印與終端機控制字元，避免攻擊者控制的字串欺騙審批畫面。"""
    s = str(s)
    cut = len(s) > limit
    out = "".join(c if c.isprintable() else "\\u%04x" % ord(c) for c in s[:limit])
    return out + ("…" if cut else "")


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
    ip = ipaddress.ip_address(str(s).strip())
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def in_nets(ip, nets):
    a = ipaddress.ip_address(ip)
    return any(a.version == n.version and a in n for n in nets)
