"""v0.6.0 單元測試：受信任代理、XFF 解析、Cloudflare 快取與模擬 API、doctor 檢查。"""
import http.server, json, os, tempfile, threading, time, unittest, urllib.error, urllib.request
from charter_shield import collect, config, hooks, proxy
from charter_shield.auditlog import AuditLog
from charter_shield.gate import Gate, Refused


class FakeFW:
    def __init__(self):
        self.banned = []
        self.slowed = []
        self.perms = []
        self.removed = []

    def ban(self, ip, secs):
        self.banned.append((ip, secs))

    def slow(self, ip, secs):
        self.slowed.append((ip, secs))

    def perm(self, net):
        self.perms.append(net)

    def remove(self, kind, target):
        self.removed.append((kind, target))


class FakeHost:
    def local_ips(self):
        return ["127.0.0.1", "::1"]


class MockHTTP:
    def __init__(self, handler_cls):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self.srv.server_address[1]
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class TestV06Proxy(unittest.TestCase):
    def _cfg(self, **over):
        base = {"admin_allowlist": ["10.99.0.1/32"]}
        base.update(over)
        return config.build(base)

    def test_config_validation(self):
        with self.assertRaises(config.ConfigError):
            self._cfg(proxy={"enabled": True, "trusted_proxies": ["0.0.0.0/0"]})
        with self.assertRaises(config.ConfigError):
            self._cfg(proxy={"enabled": True, "trusted_proxies": ["not-an-ip"]})
        with self.assertRaises(config.ConfigError):
            self._cfg(proxy={"enabled": True, "headers": ["X-Evil-Header"]})
        with self.assertRaises(config.ConfigError):
            self._cfg(proxy={"enabled": True, "enforce_at": "nft"})
        with self.assertRaises(config.ConfigError):
            self._cfg(proxy={"cloudflare": {"api_token_env": "bad-env-name"}})
        with self.assertRaises(config.ConfigError):
            self._cfg(proxy={"cloudflare": {"ips_v4_url": "http://example.com/ips"}})
        cfg = self._cfg(proxy={"enabled": True, "trusted_proxies": ["10.0.0.0/8", "2001:db8:1::/48"]})
        self.assertTrue(cfg["proxy"]["enabled"])

    def test_xff_rightmost_nontrusted_and_spoof(self):
        cfg = self._cfg(proxy={"enabled": True, "trusted_proxies": ["10.0.0.0/8", "192.168.1.10/32"]})
        res = proxy.TrustedProxyResolver(cfg["proxy"])

        # Untrusted peer sending spoofed XFF -> ignored, returns peer + warning
        ip, via, warn = res.resolve("198.51.100.7", {"X-Forwarded-For": "203.0.113.5"})
        self.assertEqual(ip, "198.51.100.7")
        self.assertFalse(via)
        self.assertEqual(warn, "untrusted_peer_forwarding_header")

        # Trusted peer with spoofed left-side XFF -> takes right-most non-trusted
        ip, via, warn = res.resolve("10.0.0.2", {"X-Forwarded-For": "1.2.3.4, 203.0.113.9, 192.168.1.10"})
        self.assertEqual(ip, "203.0.113.9")
        self.assertTrue(via)
        self.assertIsNone(warn)

        # Trusted peer with CF-Connecting-IP prioritized
        ip, via, warn = res.resolve("10.0.0.2", {"CF-Connecting-IP": "203.0.113.42", "X-Forwarded-For": "1.2.3.4"})
        self.assertEqual(ip, "203.0.113.42")
        self.assertTrue(via)

        # Malformed header from trusted peer -> ProxyHeaderError
        with self.assertRaises(proxy.ProxyHeaderError):
            res.resolve("10.0.0.2", {"X-Forwarded-For": "203.0.113.9, bogus-ip"})
        with self.assertRaises(proxy.ProxyHeaderError):
            res.resolve("10.0.0.2", {"CF-Connecting-IP": "999.1.1.1"})

    def test_cloudflare_cache_refresh_and_fallback(self):
        state = {"fail": False}

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                if state["fail"]:
                    self.send_response(503); self.end_headers(); return
                body = b"173.245.48.0/20\n103.21.244.0/22\n" if self.path == "/v4" else b"2400:cb00::/32\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        mock = MockHTTP(H)
        try:
            with tempfile.TemporaryDirectory() as td:
                cf_file = os.path.join(td, "cf.json")
                cfg = self._cfg(proxy={
                    "enabled": True,
                    "cloudflare": {
                        "enabled": True,
                        "ips_v4_url": f"http://127.0.0.1:{mock.port}/v4",
                        "ips_v6_url": f"http://127.0.0.1:{mock.port}/v6",
                        "cache_file": cf_file,
                        "refresh_seconds": 60,
                    },
                })
                res = proxy.TrustedProxyResolver(cfg["proxy"])
                ok, err = res.cf_cache.refresh(now=1000.0)
                self.assertTrue(ok, err)
                self.assertTrue(res.is_trusted("173.245.48.5"))
                self.assertTrue(res.is_trusted("2400:cb00::1"))
                self.assertFalse(res.is_trusted("198.51.100.1"))

                # Reload from disk cache when server fails -> falls back to last good copy
                state["fail"] = True
                res2 = proxy.TrustedProxyResolver(cfg["proxy"])
                self.assertTrue(res2.is_trusted("173.245.48.5"))
                ok2, err2 = res2.cf_cache.refresh(now=2000.0)
                self.assertFalse(ok2)
                self.assertTrue(res2.is_trusted("173.245.48.5"))
        finally:
            mock.close()

    def test_gate_never_bans_proxy_and_enforces_at_hook_and_cf_api(self):
        calls = []

        class CFHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode())
                calls.append(("POST", self.path, self.headers.get("Authorization"), body))
                out = json.dumps({"success": True, "result": {"id": "cf-rule-123"}}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
            def do_DELETE(self):
                calls.append(("DELETE", self.path, self.headers.get("Authorization"), None))
                out = json.dumps({"success": True, "result": {"id": "cf-rule-123"}}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

        mock = MockHTTP(CFHandler)
        os.environ["TEST_CF_TOKEN_V06"] = "tok-secret-mock"
        try:
            with tempfile.TemporaryDirectory() as td:
                os.chmod(td, 0o700)
                cfg = self._cfg(proxy={
                    "enabled": True,
                    "trusted_proxies": ["10.0.0.2/32"],
                    "enforce_at": "hook",
                    "cloudflare": {
                        "enabled": True,
                        "cache_file": os.path.join(td, "cf.json"),
                        "api_enabled": True,
                        "api_token_env": "TEST_CF_TOKEN_V06",
                        "zone_id": "zone-abc",
                        "api_base_url": f"http://127.0.0.1:{mock.port}/client/v4",
                    },
                })
                res = proxy.TrustedProxyResolver(cfg["proxy"])
                cf_api = proxy.CloudflareAPI(cfg["proxy"]["cloudflare"])
                fw = FakeFW()
                now = [1000.0]
                g = Gate(cfg, AuditLog(td), fw, host=FakeHost(), clock=lambda: now[0], proxy=res, cf_api=cf_api)

                # Refuses to ban trusted proxy IP or subnet overlapping it
                with self.assertRaises(Refused):
                    g.check("temp_ban", "10.0.0.2")
                with self.assertRaises(Refused):
                    g.check("block_subnet", "10.0.0.0/24")

                # Banning a real client behind proxy: does NOT call nft fw.ban, DOES block at hook access(), DOES call mock CF API
                g.mark_proxied("203.0.113.55")
                ok = g.auto("temp_ban", "203.0.113.55", ref=1)
                self.assertTrue(ok)
                self.assertEqual(fw.banned, [])
                allow_client, why = g.access("203.0.113.55", "web")
                self.assertFalse(allow_client)
                self.assertEqual(why, "banned")
                allow_other, _ = g.access("203.0.113.56", "web")
                self.assertTrue(allow_other)
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][0], "POST")
                self.assertEqual(calls[0][2], "Bearer tok-secret-mock")
                self.assertEqual(calls[0][3]["configuration"]["value"], "203.0.113.55")

                # Unban cleans up mock CF rule
                rel = g.release("203.0.113.55")
                self.assertTrue(rel["ok"])
                self.assertEqual(len(calls), 2)
                self.assertEqual(calls[1][0], "DELETE")
                self.assertIn("cf-rule-123", calls[1][1])
        finally:
            os.environ.pop("TEST_CF_TOKEN_V06", None)
            mock.close()

    def test_parse_web_with_proxy_headers(self):
        cfg = self._cfg(proxy={"enabled": True, "trusted_proxies": ["10.0.0.2/32"]})
        res = proxy.TrustedProxyResolver(cfg["proxy"])
        line = '10.0.0.2 - - [30/Dec/2026:12:00:00 +0800] "GET /.env HTTP/1.1" 404 123 "-" "curl/8.0" xff="1.2.3.4, 203.0.113.77"'
        r = collect.parse_web(line, res)
        self.assertIsNotNone(r)
        self.assertEqual(r[1], "203.0.113.77")

        spoof = '198.51.100.8 - - [30/Dec/2026:12:00:00 +0800] "GET /.env HTTP/1.1" 404 123 "-" "curl/8.0" xff="203.0.113.77"'
        r2 = collect.parse_web(spoof, res)
        self.assertEqual(r2[1], "198.51.100.8")

    def test_hooks_http_bad_proxy_header_returns_400(self):
        seen = []
        def ask(op, q):
            seen.append((op, q))
            if q["proxy_headers"]["X-Forwarded-For"] == "bad-ip":
                return {"error": "bad_proxy_header"}
            return {"allow": True, "reason": ""}

        srv = hooks.serve("127.0.0.1:0", ask, 4)
        port = srv.server_address[1]
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/auth", headers={
                "X-Shield-Peer": "10.0.0.2",
                "X-Forwarded-For": "bad-ip",
            })
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=3)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            srv.shutdown(); srv.server_close()

    def test_proxy_doctor_checks(self):
        out = []
        say = lambda lvl, msg: out.append((lvl, msg))
        cfg = self._cfg(proxy={"enabled": True, "trusted_proxies": []}, hooks={"http_listen": ""})
        proxy.proxy_doctor(cfg, say)
        levels = [x[0] for x in out]
        self.assertIn("FAIL", levels)
        self.assertTrue(any("trusted_proxies 為空" in m for _, m in out))
        self.assertTrue(any("http_listen" in m for _, m in out))


if __name__ == "__main__":
    unittest.main()
