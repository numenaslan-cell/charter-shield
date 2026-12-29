#!/usr/bin/env python3
"""測試用登入服務：同一帳號失敗 5 次就鎖住，並把每次結果送到 agent-shield 掛勾。"""
import json, socket, threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

fails, lock = Counter(), threading.Lock()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_GET(self):
        u = urlsplit(self.path); q = parse_qs(u.query)
        with lock:
            if u.path == "/stats":
                body = json.dumps({"attempts": sum(fails.values()), "users": len(fails), "max": max(fails.values(), default=0),
                                   "locked": sum(1 for v in fails.values() if v >= 5)})
            elif u.path == "/reset":
                fails.clear(); body = "ok"
            else:
                user = q.get("u", ["?"])[0]
                fails[user] += 1
                body = "locked" if fails[user] >= 5 else "denied"
                try:
                    s = socket.socket(socket.AF_UNIX); s.connect("/run/agent-shield/hook.sock")
                    s.sendall((json.dumps({"ip": self.headers["X-Real-IP"], "user": user, "success": False, "service": "labweb"}) + "\n").encode())
                    s.close()
                except OSError:
                    pass
        b = body.encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)


ThreadingHTTPServer(("127.0.0.1", 8082), H).serve_forever()
