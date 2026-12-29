"""登入前的額外把關：分散式攻擊模式、帳號失敗預算、SSH 陌生來源嚴格模式、舊密碼用戶端辨識。"""
import re, time
from collections import deque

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
        if len(self.m) > 20000:
            self.gc()
            if len(self.m) > 20000:
                self.m.clear()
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

    def dump(self):
        return {"storm": self.storm, "budget": self.budget, "src": self.src}

    def load(self, d):
        self.storm, self.budget, self.src = d.get("storm", {}), d.get("budget", {}), d.get("src", {})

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
            if any(t > now - 10 for t in self.fly.get((svc, ip), ())):
                return "too_many_parallel"
        if self._storm_on(svc):
            if self.storm.get(svc, 0) > now:
                return "storm"
            live = sum(1 for (s, _), ts in self.fly.items() if s == svc for t in ts if t > now - 10)
            if live >= self.c["storm"]["max_inflight"]:
                return "busy"
        self.fly.setdefault((svc, ip), []).append(now)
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
        if b["enabled"]:
            self.budget[user] = [t for t in self.budget.get(user, []) if t > now - b["window"]][-(int(b["max_failures"])):] + [now]
        if self._strict(svc):
            h = [t for t in self.src.get(ip, []) if t > now - max(k["window"], k["hold_seconds"])] + [now]
            self.src[ip] = h[-10:]
            if sum(1 for t in h if t > now - k["window"]) == k["max_failures"]:
                self.g._w("ssh_strict", target=ip, mode=self.g.mode, failures=len(h), until=now + k["hold_seconds"])
        if self._storm_on(svc):
            q = self.fails.setdefault(svc, deque(maxlen=5000))
            q.append((now, ip, user))
            while q and q[0][0] < now - s["window"]:
                q.popleft()
            ns, nu = len({x[1] for x in q}), len({x[2] for x in q})
            if ns >= s["min_sources"] and nu >= s["min_users"] and self.storm.get(svc, 0) <= now:
                self.storm[svc] = now + s["seconds"]
                self.g._w("storm_on", service=svc, mode=self.g.mode, sources=ns, users=nu, until=self.storm[svc])
                q.clear()

    def forget(self, x):
        self.dirty = True
        return [n for n, m in (("storm", self.storm), ("budget", self.budget), ("ssh_strict", self.src)) if m.pop(x, None) is not None]

    def gc(self):
        now = self.g.clock()
        self.stale.gc()
        self.fly = {k: v for k, v in self.fly.items() if v[-1] > now - 10}
        self.storm = {k: v for k, v in self.storm.items() if v > now}
        for m, w in ((self.budget, self.c["budget"]["window"]), (self.src, max(self.c["ssh_strict"]["window"], self.c["ssh_strict"]["hold_seconds"]))):
            for k in [k for k, v in m.items() if not v or v[-1] < now - w]:
                del m[k]
            while len(m) > 50000:
                del m[next(iter(m))]
