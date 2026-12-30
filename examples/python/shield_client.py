"""憲盾登入掛勾用戶端與中介層範例（Python 標準函式庫）。"""
import hashlib, hmac, json, os, secrets, socket, threading, time
from http.cookies import SimpleCookie
from urllib.parse import parse_qs

SOCK = "/run/charter-shield/hook.sock"


class Shield:
    def __init__(self, service="web", sock=SOCK, fail_closed=False, callback_key=b"", fp_key=None):
        self.service, self.sock, self.closed, self.cbkey = service, sock, fail_closed, callback_key
        self.fp_key = fp_key or os.urandom(32)      # 只在記憶體
        self.revoked, self.lock = [], threading.Lock()

    def _ask(self, **m):
        s = socket.socket(socket.AF_UNIX); s.settimeout(3)
        try:
            s.connect(self.sock)
            s.sendall((json.dumps({"service": self.service, **m}) + "\n").encode())
            with s.makefile("rb") as f:
                r = json.loads(f.readline(1 << 20))
            return r if isinstance(r, dict) else None
        except (OSError, ValueError):
            return None
        finally:
            s.close()

    def check(self, ip, user, device=""):
        r = self._ask(op="check", ip=ip, user=user[:128], device=device[:256])
        return (not self.closed) if r is None else r.get("allow") is True

    def report(self, ip, user, ok, password="", device=""):
        m = {"op": "report", "ip": ip, "user": user[:128], "success": bool(ok), "device": device[:256]}
        if not ok and password:      # 只送指紋，不送密碼
            m["pwfp"] = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8", "replace"), self.fp_key + user.encode("utf-8", "replace"), 100_000).hex()
        return self._ask(**m)

    @staticmethod
    def new_device():
        return secrets.token_urlsafe(32)

    # ---- 撤銷 ----
    def on_callback(self, body, signature):
        """回呼端點呼叫。簽章不符回傳 False。"""
        if not self.cbkey or not hmac.compare_digest(hmac.new(self.cbkey, body, hashlib.sha256).hexdigest().encode(), (signature or "").encode()):
            return False
        with self.lock:
            self.revoked.append(json.loads(body))
        return True

    def poll(self):
        r = self._ask(op="revocations", ip="127.0.0.1", user="")
        if r:
            with self.lock:
                self.revoked = r["revoked"]

    def is_revoked(self, user, ip, issued_at):
        with self.lock:
            return any(issued_at <= e["at"] and (e["src"] == ip or user in e["accounts"]) for e in self.revoked)


def device_from(cookie):
    c = SimpleCookie()
    try:
        c.load(cookie or "")
    except Exception:
        return ""
    return c["shield_dev"].value if "shield_dev" in c else ""


class WSGILogin:
    """通用 WSGI 中介層（Flask 等）。verify(user, password) -> bool；issue(user, ip) -> 回應本文。"""
    def __init__(self, app, shield, verify, issue, path="/login", ip_header=None):
        self.app, self.s, self.verify, self.issue, self.path, self.hdr = app, shield, verify, issue, path, ip_header

    def __call__(self, env, start):
        if env["PATH_INFO"] != self.path or env["REQUEST_METHOD"] != "POST":
            return self.app(env, start)
        ip = (env.get(self.hdr) if self.hdr else None) or env["REMOTE_ADDR"]
        cl = env.get("CONTENT_LENGTH") or "0"
        n = min(int(cl), 8192) if cl.isascii() and cl.isdigit() else 0
        f = parse_qs(env["wsgi.input"].read(n).decode(errors="replace"))
        user, pw = f.get("user", [""])[0], f.get("password", [""])[0]
        dev = device_from(env.get("HTTP_COOKIE"))
        hdr = [("Content-Type", "text/plain")]
        if not self.s.check(ip, user, dev):
            start("429 Too Many Requests", hdr); return [b"try later"]
        ok = self.verify(user, pw)
        dev = dev or self.s.new_device()
        self.s.report(ip, user, ok, pw, dev)
        if not ok:
            start("401 Unauthorized", hdr); return [b"denied"]
        hdr.append(("Set-Cookie", f"shield_dev={dev}; HttpOnly; SameSite=Lax; Path=/; Max-Age=7776000"))   # 正式環境加 Secure
        start("200 OK", hdr); return [self.issue(user, ip).encode()]


def flask_protect(app, shield, verify, issue, **kw):
    app.wsgi_app = WSGILogin(app.wsgi_app, shield, verify, issue, **kw)
    return app


def django_login(shield, verify, path="/login"):
    """Django 中介層工廠。放進 MIDDLEWARE 之前先綁定成模組層級名稱。"""
    from django.http import HttpResponse

    class M:
        def __init__(self, get_response):
            self.next = get_response

        def __call__(self, req):
            if req.path != path or req.method != "POST":
                return self.next(req)
            ip, user, pw = req.META["REMOTE_ADDR"], req.POST.get("user", ""), req.POST.get("password", "")
            dev = req.COOKIES.get("shield_dev", "")
            if not shield.check(ip, user, dev):
                return HttpResponse("try later", status=429)
            ok = verify(user, pw)
            dev = dev or shield.new_device()
            shield.report(ip, user, ok, pw, dev)
            resp = self.next(req)
            if ok:
                resp.set_cookie("shield_dev", dev, httponly=True, secure=True, samesite="Lax", max_age=7776000)
            return resp
    return M
