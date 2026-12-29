#!/usr/bin/env python3
"""用 examples/python 的中介層跑一個測試登入服務。"""
import os, secrets, sys, time
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, WSGIRequestHandler, make_server
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../examples/python"))
from shield_client import Shield, WSGILogin

s = Shield("lab4", callback_key=open("/run/ashield-lab/cb.key", "rb").read())
sess = {}


def issue(u, ip):
    t = secrets.token_hex(8); sess[t] = (u, ip, time.time()); return t


def app(env, start):
    if env["PATH_INFO"] == "/revoke":
        body = env["wsgi.input"].read(int(env.get("CONTENT_LENGTH") or 0))
        ok = s.on_callback(body, env.get("HTTP_X_SHIELD_SIGNATURE"))
        start("200 OK" if ok else "403 Forbidden", []); return [b""]
    x = sess.get(env.get("QUERY_STRING", ""))
    if not x or s.is_revoked(*x):
        start("401 Unauthorized", []); return [b"no"]
    start("200 OK", []); return [b"yes"]


class S(ThreadingMixIn, WSGIServer): daemon_threads = True
class Q(WSGIRequestHandler):
    def log_message(self, *a): pass


w = WSGILogin(app, s, lambda u, p: p == "Lab-Only-Pass-1", issue, ip_header="HTTP_X_REAL_IP")
make_server("127.0.0.1", 8083, w, S, Q).serve_forever()
