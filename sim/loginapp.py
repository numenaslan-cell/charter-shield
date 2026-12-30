#!/usr/bin/env python3
"""測試用登入服務：同一帳號失敗 5 次就鎖住。
/login  事後通知（非同步）
/slogin 驗證前先問 charter-shield，驗證後同步回報"""
import json, socket, threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

fails, lock = Counter(), threading.Lock()


def hook(msg, wait=False):
    try:
        s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect("/run/charter-shield/hook.sock")
        s.sendall((json.dumps({**msg, "service": "labweb"}) + "\n").encode())
        r = json.loads(s.makefile().readline()) if wait else {}
        s.close()
        return r
    except (OSError, ValueError):
        return {}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def reply(self, code, body):
        b = body.encode()
        self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path); q = parse_qs(u.query)
        ip, user = self.headers.get("X-Real-IP"), q.get("u", ["?"])[0]
        if u.path == "/stats":
            with lock:
                return self.reply(200, json.dumps({"attempts": sum(fails.values()), "users": len(fails), "max": max(fails.values(), default=0),
                                                   "locked": sum(1 for v in fails.values() if v >= 5)}))
        if u.path == "/reset":
            with lock: fails.clear()
            return self.reply(200, "ok")
        sync = u.path == "/slogin"
        if sync and not hook({"op": "check", "ip": ip, "user": user}, True).get("allow", True):
            return self.reply(429, "refused")
        with lock:
            fails[user] += 1
            body = "locked" if fails[user] >= 5 else "denied"
        hook({"ip": ip, "user": user, "success": False, **({"op": "report"} if sync else {})}, sync)
        self.reply(200, body)


ThreadingHTTPServer(("127.0.0.1", 8082), H).serve_forever()
