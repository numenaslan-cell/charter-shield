"""登入前的額外把關：分散式攻擊模式、帳號失敗預算、SSH 陌生來源嚴格模式、舊密碼用戶端辨識。"""
import ipaddress, re, time
from collections import deque
from .util import cap


def _origin(ip):
    """IPv6 一個用戶通常拿到整個 /64，算成同一個來源。"""
    return str(ipaddress.ip_network(ip + "/64", strict=False)) if ":" in ip else ip

FP = re.compile(r"[0-9a-f]{32,64}")


class Stale:
    """只在記憶體保存 (來源, 帳號) 最近一次失敗的密碼指紋。不落地、不寫紀錄。"""
    def __init__(self, c, clock=time.time):
        self.c, self.clock, self.m = c, clock, {}

    def seen(self, ip, user, fp):
        """回傳 True 代表同一來源對同一帳號重複送出同一個錯誤密碼。"""
        if not self.c["enabled"] or not isinstance(fp, str) or not FP.fullmatch(fp):
            return False
        now, k = self.clock(), (ip, user)
        old = self.m.get(k)
        cap(self.m, 20000)
        self.m.pop(k, None)
        self.m[k] = (fp, now)
        return bool(old and old[0] == fp and now - old[1] <= self.c["ttl_seconds"])

    def drop(self, ip, user):
        self.m.pop((ip, user), None)

    def gc(self):
        lim = self.clock() - self.c["ttl_seconds"]
        self.m = {k: v for k, v in self.m.items() if v[1] >= lim}


class Policy:
    def __init__(self, gate):
        self.g, self.c = gate, gate.cfg["shielding"]
        self.storm = {}          # svc -> until
        self.fails = {}          # svc -> deque[(ts, ip, user)]
        self.budget = {}         # user -> [ts]
        self.src = {}            # ip -> [ts]
        self.fly = {}            # (svc, ip) -> [ts]
        self.stale = Stale(self.c["stale"], gate.clock)
        self.dirty = False
        self.grace = {}          # svc -> 管理者手動解除後，這段時間不再進入 storm

    def dump(self):
        return {"storm": self.storm, "budget": self.budget, "src": self.src, "grace": self.grace}

    def load(self, d):
        if not isinstance(d, dict):
            return
        num = lambda x: isinstance(x, (int, float))
        now, span = self.g.clock(), self.c["storm"]["seconds"]
        dd = lambda k: d.get(k) if isinstance(d.get(k), dict) else {}
        self.storm = {k: min(v, now + span) for k, v in dd("storm").items() if num(v)}
        self.grace = {k: min(v, now + span) for k, v in dd("grace").items() if num(v)}
        clean = lambda m: {k: [t for t in v if num(t) and t <= now + 60] for k, v in m.items() if isinstance(v, list)}
        self.budget, self.src = clean(dd("budget")), clean(dd("src"))

    def _storm_on(self, svc):
        s = self.c["storm"]
        return s["enabled"] and (svc in s["services"] or "*" in s["services"])

    def _strict(self, svc):
        return svc == "ssh" and self.c["ssh_strict"]["enabled"]

    def check(self, ip, user, svc):
        """只對陌生來源呼叫。"""
        now = self.g.clock()
        b = self.c["budget"]
        if b["enabled"] and sum(1 for t in self.budget.get(user, ()) if t > now - b["window"]) >= b["max_failures"]:
            return "budget"
        k = self.c["ssh_strict"]
        if self._strict(svc):
            if sum(1 for t in self.src.get(ip, ()) if t > now - k["hold_seconds"]) >= k["max_failures"]:
                return "ssh_strict"
            if any(now - 10 < t <= now for t in self.fly.get((svc, ip), ())):
                return "too_many_parallel"
        if self._storm_on(svc):
            if self.storm.get(svc, 0) > now:
                return "storm"
            live = sum(1 for (s, _), ts in self.fly.items() if s == svc for t in ts if now - 10 < t <= now)
            if live >= self.c["storm"]["max_inflight"]:
                return "busy"
        self.fly.setdefault((svc, ip), []).append(now)
        cap(self.fly, 50000)
        return ""

    def release(self, ip, svc):
        fl = self.fly.get((svc, ip))
        if fl:
            fl.pop()
            if not fl:
                del self.fly[(svc, ip)]

    def failed(self, ip, user, svc):
        now = self.g.clock()
        self.dirty = True
        b, k, s = self.c["budget"], self.c["ssh_strict"], self.c["storm"]
        cap(self.budget, 50000); cap(self.src, 50000)
        if b["enabled"]:
            self.budget[user] = [t for t in self.budget.pop(user, []) if t > now - b["window"]][-(int(b["max_failures"])):] + [now]
        if self._strict(svc):
            h = [t for t in self.src.get(ip, []) if t > now - max(k["window"], k["hold_seconds"])] + [now]
            self.src.pop(ip, None)
            self.src[ip] = h[-max(10, int(k["max_failures"]) + 1):]
            if sum(1 for t in h if t > now - k["window"]) == k["max_failures"]:
                self.g._w("ssh_strict", target=ip, mode=self.g.mode, failures=len(h), until=now + k["hold_seconds"])
        if self._storm_on(svc) and self.storm.get(svc, 0) <= now and self.grace.get(svc, 0) <= now:
            cap(self.fails, 1000)
            q = self.fails.setdefault(svc, deque(maxlen=5000))
            q.append((now, _origin(ip), user))
            while q and not now - s["window"] <= q[0][0] <= now:
                q.popleft()
            if len(q) < max(s["min_sources"], s["min_users"]):
                return
            ns, nu = len({x[1] for x in q}), len({x[2] for x in q})
            if ns >= s["min_sources"] and nu >= s["min_users"]:
                self.storm[svc] = now + s["seconds"]
                self.g._w("storm_on", service=svc, mode=self.g.mode, sources=ns, users=nu, until=self.storm[svc])
                q.clear()

    def forget(self, x):
        self.dirty = True
        if self.storm.get(x, 0) > self.g.clock():
            self.grace[x] = self.g.clock() + self.c["storm"]["seconds"]
            self.fails.pop(x, None)
        return [n for n, m in (("storm", self.storm), ("budget", self.budget), ("ssh_strict", self.src)) if m.pop(x, None) is not None]

    def gc(self):
        now = self.g.clock()
        self.stale.gc()
        self.fly = {k: v for k, v in self.fly.items() if v and v[-1] > now - 10}
        span = self.c["storm"]["seconds"]
        self.storm = {k: min(v, now + span) for k, v in self.storm.items() if v > now}
        self.grace = {k: v for k, v in self.grace.items() if v > now}
        self.fails = {k: q for k, q in self.fails.items() if q and q[-1][0] >= now - self.c["storm"]["window"]}
        for m, w in ((self.budget, self.c["budget"]["window"]), (self.src, max(self.c["ssh_strict"]["window"], self.c["ssh_strict"]["hold_seconds"]))):
            for k in [k for k, v in m.items() if not v or v[-1] < now - w]:
                del m[k]
            cap(m, 50000)
