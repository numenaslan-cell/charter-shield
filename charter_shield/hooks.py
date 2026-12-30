"""nginx auth_request 與誘餌內容用的本機 HTTP 服務。優先使用 Unix socket + SO_PEERCRED；127.0.0.1 僅供相容移轉。"""
import base64, binascii, grp, os, secrets, socket, socketserver, struct, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from .util import norm_ip

HIDDEN_LINK = '<a href="{p}" rel="nofollow" tabindex="-1" aria-hidden="true" style="display:none">.</a>'


def new_bait():
    return {"user": "deploy_" + secrets.token_hex(3), "token": "dpl_" + secrets.token_hex(16)}


def bait_body(b):
    """純文字假設定，不含任何會在對方機器上執行的內容。"""
    return f"[deploy]\nhost = 127.0.0.1\nuser = {b['user']}\napi_key = {b['token']}\n"


def creds(auth, key):
    out = auth + " " + key
    if auth[:6].lower() == "basic ":
        try:
            out += " " + base64.b64decode(auth[6:].strip()).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            pass
    return out[:2000]


def cookie(h):
    for part in h[:4000].split(";"):
        k, _, v = part.strip().partition("=")
        if k == "shield_dev":
            return v[:256]
    return ""


import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def callback(url, key, payload):
    """把撤銷通知送到本機應用程式，附 HMAC-SHA256 簽章。失敗重試三次。"""
    import hashlib, hmac, json, time, urllib.request
    body = json.dumps(payload).encode()
    sig = hmac.new(key, body, hashlib.sha256).hexdigest()

    def go():
        for i in range(3):
            try:
                r = urllib.request.Request(url, body, {"Content-Type": "application/json", "X-Shield-Signature": sig})
                urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect).open(r, timeout=5).close()
                return
            except OSError:
                time.sleep(1 + i)
        import sys
        print(f"撤銷回呼失敗：{url}", file=sys.stderr)
    threading.Thread(target=go, daemon=True).start()


def serve(listen, ask, max_slow):
    host, port = listen.rsplit(":", 1)
    slow = threading.BoundedSemaphore(int(max_slow))

    class H(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *a): pass

        def send(self, code, body="", headers=()):
            b = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(b)))
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(b)

        def do_GET(self):
            try:
                u = urlsplit(self.path)
            except ValueError:
                return self.send(400)
            peer_hdr = self.headers.get("X-Shield-Peer", "")
            raw_peer = peer_hdr or self.headers.get("X-Real-IP", "")
            try:
                ip = norm_ip(raw_peer)
            except ValueError:
                return self.send(400)
            proxy_headers = {
                "CF-Connecting-IP": self.headers.get("CF-Connecting-IP", "")[:256],
                "X-Forwarded-For": self.headers.get("X-Forwarded-For", "")[:1024],
                "X-Real-IP": self.headers.get("X-Real-IP", "")[:256] if peer_hdr else "",
            }
            q = {"ip": ip, "proxy_headers": proxy_headers,
                 "uri": self.headers.get("X-Original-URI", "/")[:2000], "ua": self.headers.get("User-Agent", "")[:500],
                 "area": parse_qs(u.query).get("area", [""])[0], "user": self.headers.get("X-Shield-User", "")[:128],
                 "authed": self.headers.get("X-Shield-Auth") == "1", "mfa": self.headers.get("X-Shield-MFA") == "1",
                 "device": cookie(self.headers.get("Cookie", "")),
                 "cred": creds(self.headers.get("Authorization", "")[:1000], self.headers.get("X-Api-Key", "")[:500])}
            op = "trap" if u.path.startswith("/trap") else "auth" if u.path == "/auth" else None   # nginx 會把剩餘路徑接在後面
            if not op:
                return self.send(404)
            r = ask(op, q)
            if r is None:
                return self.send(503)
            if r.get("error") == "bad_proxy_header":
                return self.send(400, "bad proxy header")
            if r.get("delay") and slow.acquire(blocking=False):
                try:
                    threading.Event().wait(r["delay"])
                finally:
                    slow.release()
            if op == "trap":
                return self.send(200 if r.get("body") else 404, r.get("body") or "not found")
            if r["allow"]:
                return self.send(204)
            return self.send(401 if r["reason"] in ("unauthenticated", "mfa_required") else 403, "", [("X-Shield-Reason", r["reason"])])
        do_HEAD = do_POST = do_GET

    slots = threading.BoundedSemaphore(256 + int(max_slow))

    class S(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 128

        def process_request(self, req, addr):
            if not slots.acquire(blocking=False):
                self.shutdown_request(req); return
            try:
                super().process_request(req, addr)
            except Exception:
                slots.release(); raise

        def process_request_thread(self, req, addr):
            try:
                super().process_request_thread(req, addr)
            finally:
                slots.release()

    srv = S((host, int(port)), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _peer_cred(sock):
    _, uid, gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return uid, gid


def serve_unix(sock_path, ask, max_slow, group="", allowed_uids=()):
    """透過 Unix domain socket 提供 auth_request HTTP 服務，並以 SO_PEERCRED 核對呼叫者身分。"""
    slow = threading.BoundedSemaphore(int(max_slow))
    allow_u = {0} | {int(u) for u in allowed_uids if str(u).isdigit()}
    allow_g = None
    if group:
        try:
            allow_g = grp.getgrnam(group).gr_gid
        except KeyError:
            allow_g = None

    class H(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *a): pass

        def send(self, code, body="", headers=()):
            b = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(b)))
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(b)

        def do_GET(self):
            try:
                uid, gid = _peer_cred(self.connection)
            except OSError:
                return self.send(403, "peercred unavailable")
            if uid not in allow_u and (allow_g is None or gid != allow_g):
                return self.send(403, "unauthorized peer")
            try:
                u = urlsplit(self.path)
            except ValueError:
                return self.send(400)
            peer_hdr = self.headers.get("X-Shield-Peer", "")
            raw_peer = peer_hdr or self.headers.get("X-Real-IP", "")
            try:
                ip = norm_ip(raw_peer)
            except ValueError:
                return self.send(400)
            proxy_headers = {
                "CF-Connecting-IP": self.headers.get("CF-Connecting-IP", "")[:256],
                "X-Forwarded-For": self.headers.get("X-Forwarded-For", "")[:1024],
                "X-Real-IP": self.headers.get("X-Real-IP", "")[:256] if peer_hdr else "",
            }
            q = {"ip": ip, "proxy_headers": proxy_headers,
                 "uri": self.headers.get("X-Original-URI", "/")[:2000], "ua": self.headers.get("User-Agent", "")[:500],
                 "area": parse_qs(u.query).get("area", [""])[0], "user": self.headers.get("X-Shield-User", "")[:128],
                 "authed": self.headers.get("X-Shield-Auth") == "1", "mfa": self.headers.get("X-Shield-MFA") == "1",
                 "device": cookie(self.headers.get("Cookie", "")),
                 "cred": creds(self.headers.get("Authorization", "")[:1000], self.headers.get("X-Api-Key", "")[:500])}
            op = "trap" if u.path.startswith("/trap") else "auth" if u.path == "/auth" else None
            if not op:
                return self.send(404)
            r = ask(op, q)
            if r is None:
                return self.send(503)
            if r.get("error") == "bad_proxy_header":
                return self.send(400, "bad proxy header")
            if r.get("delay") and slow.acquire(blocking=False):
                try:
                    threading.Event().wait(r["delay"])
                finally:
                    slow.release()
            if op == "trap":
                return self.send(200 if r.get("body") else 404, r.get("body") or "not found")
            if r["allow"]:
                return self.send(204)
            return self.send(401 if r["reason"] in ("unauthenticated", "mfa_required") else 403, "", [("X-Shield-Reason", r["reason"])])
        do_HEAD = do_POST = do_GET

    slots = threading.BoundedSemaphore(256 + int(max_slow))

    class US(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True
        request_queue_size = 128

        def get_request(self):
            req, addr = super().get_request()
            return req, (addr or "unix", 0)

        def process_request(self, req, addr):
            if not slots.acquire(blocking=False):
                self.shutdown_request(req); return
            try:
                super().process_request(req, addr)
            except Exception:
                slots.release(); raise

        def process_request_thread(self, req, addr):
            try:
                super().process_request_thread(req, addr)
            finally:
                slots.release()

    d = os.path.dirname(sock_path)
    if d:
        os.makedirs(d, mode=0o755, exist_ok=True)
    if os.path.lexists(sock_path):
        os.unlink(sock_path)
    srv = US(sock_path, H)
    os.chmod(sock_path, 0o660)
    if allow_g is not None:
        try:
            os.chown(sock_path, 0, allow_g)
        except PermissionError:
            pass
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
