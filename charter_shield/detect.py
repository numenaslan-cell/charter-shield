"""偵測規則。每條規則只吃事件、吐出可解釋的 Detection，不直接動系統。
外部來源的特徵集中在 signatures.py；各規則旁的「來源」註解標明出處。"""
import functools, ipaddress, math, os, posixpath, re, statistics
from collections import OrderedDict, defaultdict, deque
from urllib.parse import unquote
from . import signatures as sig
from .util import cap, in_nets, norm_ip, subject_key

MAX_TRACKED = 20000      # 每張依來源或帳號分的表最多記幾筆
MAX_ALL = 50000          # 全域失敗事件上限

HEURISTIC = "啟發式判斷：只代表節奏像自動化程式，不是 AI 代理的證據；監控、API 用戶端、爬蟲也可能符合。"


class Detection(dict):
    def __init__(self, rule, key, reason, evidence, ts, src=None, action=None, proposals=(), **extra):
        super().__init__(rule=rule, key=key, reason=reason, evidence=evidence, ts=ts, src=src,
                         action=action, proposals=[list(p) for p in proposals], **extra)


def _trim(q, now, window):
    while q and q[0][0] < now - window:
        q.popleft()


def _gaps(ts):
    return [b - a for a, b in zip(ts, ts[1:])]


def _cv(xs, mean):
    return math.sqrt(sum((x - mean) ** 2 for x in xs) / len(xs)) / mean


def _norm_path(p):
    """//a/./b/../c 這類寫法先化簡，避免繞過前綴比對。"""
    if "//" not in p and "/." not in p:
        return p
    n = posixpath.normpath("/" + p.lstrip("/"))
    return n + "/" if p.endswith("/") and n != "/" else n


@functools.lru_cache(maxsize=65536)
def subnet_of(ip):
    if "/" in str(ip):
        return str(ipaddress.ip_network(ip, strict=False))
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 64}", strict=False))


class Distinct:
    """滑動視窗內的相異項目數。"""
    def __init__(self, limit=2000):
        self.d, self.limit = OrderedDict(), limit

    def add(self, ts, item, window):
        self.d.pop(item, None); self.d[item] = ts
        while self.d:
            k, t = next(iter(self.d.items()))
            if t >= ts - window and len(self.d) <= self.limit:
                break
            del self.d[k]
        return len(self.d)

    def last(self):
        return next(reversed(self.d.values())) if self.d else 0


class Detector:
    def __init__(self, cfg):
        self.r = cfg["rules"]
        self.cool = cfg["response"]["cooldown_seconds"]
        self.v6_prefix = int(cfg["response"].get("ipv6_prefix", 64))
        self.ban_requires_handshake = bool(cfg["response"].get("ban_requires_handshake", True))
        self.confirmed = {}                    # src -> last_ts of completed handshake / app log
        self.allow = [ipaddress.ip_network(n, strict=False) for n in cfg["admin_allowlist"]]
        self.out_allow = [ipaddress.ip_network(n, strict=False) for n in self.r["web_outbound"]["allow"]]
        self.fired = {}
        top = int(max(v for r in self.r.values() for k, v in r.items() if k.startswith(("min_", "ban_", "trigger_", "warn_")) and isinstance(v, (int, float))))
        self.lim = max(2000, top * 2 + 10)
        self.fail_src = defaultdict(lambda: deque(maxlen=self.lim))     # src -> (ts, user)
        self.fail_user = defaultdict(lambda: deque(maxlen=self.lim))    # user -> (ts, src)
        self.fail_all = deque()                # (ts, src, user)
        self.all_users, self.all_src = defaultdict(int), defaultdict(int)
        self.cadence = deque(maxlen=2000)
        self.campaign = None
        self.slow_fail = defaultdict(lambda: deque(maxlen=max(1000, top * 2)))
        self.bucket = {}
        self.suspect = {}                      # src -> ts of last auth detection
        self.ports = defaultdict(lambda: Distinct(self.lim))
        self.nf = defaultdict(lambda: Distinct(self.lim))
        self.probe = defaultdict(lambda: Distinct(self.lim))
        self.reqs = defaultdict(lambda: deque(maxlen=self.lim))
        self.times = defaultdict(lambda: deque(maxlen=self.r["tempo_regular"]["min_intervals"] + 1))
        self.secs = defaultdict(OrderedDict)
        self.checked = {}
        self.probe_pats = [p.lower() for p in self.r["web_probe"]["patterns"]]
        a = self.r["agent_signature"]
        self.uas = list(sig.ARTEX_UA) + [x.lower() for x in a["extra_user_agents"]]
        self.apaths = list(sig.ARTEX_PATHS) + [x.lower() for x in a["extra_paths"]]
        self.web_accounts = set(cfg["host"]["web_accounts"])
        self.dec = cfg["deception"]
        self.traps = [t.lower() for t in self.dec["trap_paths"]] if self.dec["enabled"] else []
        self.honey = set(self.dec["honey_accounts"]) if self.dec["enabled"] else set()
        self.bait = {}                      # {"user":..., "token":...}
        self.admin = [p.lower() for p in cfg["hooks"]["admin_prefixes"]]
        self.claims = []
        for cl in self.r["forged_ua"]["claims"]:
            u, _, n = cl.partition("=")
            self.claims.append((u.lower(), [ipaddress.ip_network(x, strict=False) for x in n.split(",")]))
        self.ultra = defaultdict(list)      # src -> [ts]，由 daemon 持久化
        self.ultra_dirty = False
        self.misc = defaultdict(deque)
        self.seen_paths = defaultdict(lambda: deque(maxlen=300))   # src -> (ts, basename)
        self.static = tuple(self.r["tempo_fast"]["ignore_suffixes"])
        self.robots = tuple(p.lower() for p in self.r["robots"]["disallow"])
        self.evicted = 0

    def bound(self):
        """偽造來源洪水時限制記憶體：超過上限就淘汰最舊的。"""
        for d in self._maps() + (self.fail_user, self.fired, self.suspect, self.misc, self.seen_paths):
            if len(d) > MAX_TRACKED and cap(d, MAX_TRACKED):
                self.evicted += 1

    def is_trap(self, path):
        p = _norm_path(unquote(unquote(path[:2000])).lower().split("?", 1)[0])
        return any(p.startswith(t) for t in self.traps)

    def trap(self, ts, src, path):
        out = []
        if self._on("trap_path") and not in_nets(src, self.allow) and self.is_trap(path):
            bait = bool(self.bait) and unquote(path.split("?", 1)[0]).lower() == self.dec["bait_path"].lower()
            # 誘餌檔不立即在防火牆封鎖，讓對方有機會拿假憑證來用；位4 照樣熄滅
            self._emit(out, "trap_path", src, "碰到陷阱路徑：正常使用者不會連到這裡", {"path": path[:200]}, ts, src,
                       action="log" if bait else None)
        return out

    def bait_used(self, ts, src, where):
        out = []
        if self._on("honey_cred") and not in_nets(src, self.allow):
            self.suspect[src] = ts
            self._emit(out, "honey_cred", src, "使用了只放在誘餌設定檔裡的憑證，確認為攻擊者", {"where": where, "confirmed": True}, ts, src, confirmed=True)
        return out

    def _count(self, out, rule, ts, src, why, ev):
        c = self.r[rule]
        if not c["enabled"]:
            return
        q = self.misc[(rule, src)]; q.append((ts,)); _trim(q, ts, c["window"])
        while len(q) > 1000:
            q.popleft()
        if len(q) >= c.get("min_hits", c.get("min_retries", 1)):
            self._emit(out, rule, src, why.format(n=len(q), w=c["window"]), {**ev, "count": len(q)}, ts, src)
            q.clear()

    def retry(self, ts, src):
        out = []
        self._count(out, "no_backoff", ts, src, "被擋下後仍在 {w} 秒內重試 {n} 次", {})
        return out

    def _src(self, ip):
        return subject_key(ip, self.v6_prefix)

    def _confirm(self, src, ts):
        self.confirmed[src] = ts
        if len(self.confirmed) > MAX_TRACKED:
            cap(self.confirmed, MAX_TRACKED)

    def is_confirmed(self, src):
        return src in self.confirmed

    def _on(self, name):
        return self.r[name]["enabled"]

    def _emit(self, out, rule, key, reason, ev, ts, src=None, action=None, targets=None, credit=None, cool=None, **extra):
        k = (rule, key)
        if k in self.fired and abs(ts - self.fired[k]) < (self.cool if cool is None else cool):
            return
        self.fired.pop(k, None)
        self.fired[k] = ts
        cfg = self.r[rule]
        props = []
        targets = dict(targets or {})
        if src:
            targets.setdefault("perm_ban", src)
        for f in ("propose", "also_propose"):
            p = cfg.get(f)
            if p and targets.get(p) is not None:
                props.append((p, targets[p]))
        if credit in sig.CREDIT:
            extra["source"] = sig.CREDIT[credit]
        out.append(Detection(rule, key, reason, ev, ts, src, action or cfg["action"], props, **extra))

    def _maps(self):
        return (self.fail_src, self.slow_fail, self.bucket, self.ports, self.nf, self.probe, self.reqs, self.times, self.secs, self.checked)

    def forget(self, src):
        """解除封鎖後清掉該來源的計數，讓它重新開始。"""
        for d in self._maps() + (self.ultra,):
            d.pop(src, None)
        self.ultra_dirty = True
        self.suspect.pop(src, None)
        for k in [k for k in self.fired if k[1] == src or k[1].endswith(":" + src)]:
            del self.fired[k]

    def gc(self, now):
        horizon = max([v.get("window", 0) for k, v in self.r.items() if k != "ultra_slow"] + [self.cool])
        for d in (self.fail_src, self.fail_user, self.slow_fail, self.reqs):
            for k in [k for k, q in d.items() if not q or q[-1][0] < now - horizon]:
                del d[k]
        for d in (self.ports, self.nf, self.probe):
            for k in [k for k, q in d.items() if q.last() < now - 3600 - self.cool]:
                del d[k]
        for k in [k for k, q in self.times.items() if not q or q[-1] < now - 1800]:
            del self.times[k]
        for k in [k for k, q in self.secs.items() if not q or next(reversed(q)) < now - 600]:
            del self.secs[k]; self.checked.pop(k, None)
        self.bucket = {k: v for k, v in self.bucket.items() if v[1] >= now - 3600}
        self.misc = defaultdict(deque, {k: q for k, q in self.misc.items() if q and q[-1][0] >= now - 3600})
        self.seen_paths = defaultdict(lambda: deque(maxlen=300), {k: q for k, q in self.seen_paths.items() if q and q[-1][0] >= now - 3600})
        w = self.r["ultra_slow"]["window"]
        for k in [k for k, v in self.ultra.items() if not v or v[-1] < now - w]:
            del self.ultra[k]
        self.fired = {k: t for k, t in self.fired.items() if t >= now - self.cool}
        self.suspect = {k: t for k, t in self.suspect.items() if t >= now - horizon}

    # ---------- 登入 ----------
    def auth(self, ts, src, user, ok, service="ssh", sync=False):
        out = []
        if in_nets(src, self.allow):
            return out
        src = self._src(src)
        self._confirm(src, ts)
        user = user[:128]
        self.bound()
        sa = self.r["success_after_attack"]
        if self.bait and user == self.bait.get("user"):
            return self.bait_used(ts, src, service)
        if user in self.honey and self._on("honey_account"):
            self.suspect[src] = ts
            self._emit(out, "honey_account", src, f"嘗試登入不存在的誘餌帳號 {user}", {"user": user, "service": service}, ts, src)
            return out
        if ok:
            if self.ultra.pop(src, None):
                self.ultra_dirty = True
            if sa["enabled"]:
                q = self.fail_user.get(user, deque())
                _trim(q, ts, sa["window"])
                hot = src in self.suspect and ts - self.suspect[src] <= sa["window"]
                if hot or len(q) >= sa["min_user_failures"]:
                    why = "來源剛觸發登入攻擊規則" if hot else f"此帳號在 {sa['window']} 秒內失敗 {len(q)} 次"
                    self._emit(out, "success_after_attack", f"{user}:{src}", f"攻擊後登入成功：{why}",
                               {"user": user, "service": service, "prior_failures": len(q), "suspect_source": hot},
                               ts, src, targets={"lock_account": user if service == "ssh" else None})
            # 來源：CrowdSec ssh-time-based-bf 的 cancel_on 成功登入
            self.slow_fail.pop(src, None); self.bucket.pop(src, None)
            return out

        keep = max(self.r[n]["window"] for n in ("spray_single", "bruteforce", "lockout_guard", "success_after_attack", "account_guard"))
        qs, qu = self.fail_src[src], self.fail_user[user]
        qs.append((ts, user)); qu.append((ts, src))
        _trim(qs, ts, keep); _trim(qu, ts, keep)

        c = self.r["spray_single"]
        if c["enabled"]:
            ev = [(t, u) for t, u in qs if t >= ts - c["window"]]
            us = {u for _, u in ev}
            n, avg = len(us), len(ev) / len(us)
            if n >= c["min_users"] and avg <= c["max_avg_per_user"]:
                self.suspect[src] = ts
                g = _gaps([t for t, _ in ev])
                self._emit(out, "spray_single", src,
                           f"密碼噴灑：{c['window']} 秒內同一來源試了 {n} 個帳號（門檻 {c['min_users']}），平均每個 {avg:.1f} 次",
                           {"users": n, "failures": len(ev), "service": service, "sample": sorted(us)[:5],
                            "median_gap": round(statistics.median(g), 3) if g else None}, ts, src)
        c = self.r["bruteforce"]
        if c["enabled"]:
            n = sum(1 for t, _ in qs if t >= ts - c["window"])
            if n >= c["min_failures"]:
                self.suspect[src] = ts
                self._emit(out, "bruteforce", src, f"暴力破解：{c['window']} 秒內失敗 {n} 次（門檻 {c['min_failures']}）",
                           {"failures": n, "service": service}, ts, src)
        # 來源：CrowdSec ssh-slow-bf（漏桶 10 次、每 60 秒漏 1 次）；另加自行設計的長視窗
        c = self.r["slow_bruteforce"]
        if c["enabled"]:
            lvl, t0 = self.bucket.get(src, (0.0, ts))
            lvl = max(0.0, lvl - max(0.0, ts - t0) / c["bucket_leak_seconds"]) + 1
            self.bucket[src] = (lvl, ts)
            q = self.slow_fail[src]; q.append((ts,)); _trim(q, ts, c["window"])
            if lvl > c["bucket_capacity"] or len(q) >= c["min_failures"]:
                self.suspect[src] = ts
                self._emit(out, "slow_bruteforce", src,
                           f"慢速暴力破解：{c['window']} 秒內失敗 {len(q)} 次且沒有成功登入（門檻 {c['min_failures']}，或漏桶超過 {c['bucket_capacity']}）",
                           {"failures": len(q), "bucket": round(lvl, 1), "service": service}, ts, src, credit="cs_slow")
        c = self.r["ultra_slow"]
        if c["enabled"]:
            cap(self.ultra, 50000)
            u = [t for t in self.ultra[src] if t >= ts - c["window"]][-(int(c["min_failures"]) + 5):] + [ts]
            self.ultra[src] = u; self.ultra_dirty = True
            if len(u) >= c["min_failures"] and u[-1] - u[0] > self.r["slow_bruteforce"]["window"] / 2:
                self.suspect[src] = ts
                self._emit(out, "ultra_slow", src, f"極慢速猜密碼：{int((u[-1] - u[0]) / 3600)} 小時內累積失敗 {len(u)} 次且沒有成功登入",
                           {"failures": len(u), "service": service}, ts, src)
        c = self.r["lockout_guard"]
        if c["enabled"]:
            ss = [s for t, s in qu if t >= ts - c["window"]]
            mine = ss.count(src)
            ev = {"user": user, "failures": len(ss), "from_source": mine, "service": service}
            if len(ss) >= c["trigger_failures"] and mine >= c["min_source_failures"]:
                why = f"鎖帳號前攔截：帳號 {user} 已失敗 {len(ss)} 次（假設 {c['assumed_lockout']} 次鎖住）"
                if len(ss) >= c["ban_failures"] and c["action"] == "hold":
                    self.suspect[src] = ts
                    self._emit(out, "lockout_guard", src, why + "，暫停後仍繼續，改為封鎖", ev, ts, src, action="temp_ban")
                else:
                    if c["action"] == "temp_ban":
                        self.suspect[src] = ts
                    self._emit(out, "lockout_guard", "hold:" + src, why + "，先短暫暫停", ev, ts, src, sync=sync, cool=60)
            elif len(ss) >= c["trigger_failures"] and not (sync and self._on("account_guard")):
                self._emit(out, "lockout_guard", "acct:" + user,
                           f"帳號 {user} 已從 {len(set(ss))} 個來源失敗 {len(ss)} 次；來源太分散，只警示不封鎖",
                           {**ev, "sources": len(set(ss))}, ts, None, action="log")
        c = self.r["spray_distributed"]
        if c["enabled"]:
            self.fail_all.append((ts, src, user))
            users, per = self.all_users, self.all_src
            users[user] += 1; per[src] += 1
            while self.fail_all[0][0] < ts - c["window"] or len(self.fail_all) > MAX_ALL:
                _, s0, u0 = self.fail_all.popleft()
                for d, k in ((users, u0), (per, s0)):
                    d[k] -= 1
                    if not d[k]:
                        del d[k]
            if len(users) >= c["min_users"]:
                avg = len(self.fail_all) / len(users)
                if len(per) >= c["min_sources"] and avg <= c["max_avg_per_user"]:
                    self.campaign = ts
                    ev = {"users": len(users), "sources": len(per), "failures": len(self.fail_all), "service": service}
                    why = f"分散式密碼噴灑：{c['window']} 秒內 {len(per)} 個來源試了 {len(users)} 個帳號"
                    before = len(out)
                    self._emit(out, "spray_distributed", "campaign", why, ev, ts, None, action="log")
                    fresh = len(out) > before
                    for s, n in (per.items() if fresh else ((src, per[src]),)):
                        if n >= c["min_source_failures"]:
                            self.suspect[s] = ts
                            self._emit(out, "spray_distributed", s, why + f"；此來源失敗 {n} 次", ev, ts, s)
                    if fresh:
                        nets = defaultdict(int)
                        for s in per:
                            nets[subnet_of(s)] += 1
                        for net, n in nets.items():
                            if n >= c["subnet_min_sources"]:
                                self._emit(out, "spray_distributed", "net:" + net, why + f"；其中 {n} 個來自 {net}",
                                           {**ev, "subnet_sources": n}, ts, None, action="log", targets={"block_subnet": net})
                    else:
                        net = subnet_of(src)
                        if ("spray_distributed", "net:" + net) not in self.fired and per[src] == 1:
                            n = sum(1 for s in per if subnet_of(s) == net)
                            if n >= c["subnet_min_sources"]:
                                self._emit(out, "spray_distributed", "net:" + net, why + f"；其中 {n} 個來自 {net}",
                                           {**ev, "subnet_sources": n}, ts, None, action="log", targets={"block_subnet": net})
        # 來源：ThreatDefence fixed-rhythm-password-spray（原為單一來源 200 次、20 帳號、中位間隔 ≤2 秒）。
        # 單一來源在第 5 次就會被 spray_single 擋下，所以改成跨來源合計並降低次數。
        c = self.r["spray_cadence"]
        if c["enabled"]:
            self.cadence.append((ts, user)); _trim(self.cadence, ts, c["window"])
            if len(self.cadence) >= c["min_attempts"] and ts - self.fired.get(("spray_cadence", "all"), -1e18) >= self.cool:
                n = len({u for _, u in self.cadence})
                if n >= c["min_users"]:
                    g = statistics.median(_gaps([t for t, _ in self.cadence]))
                    if g <= c["max_median_gap"]:
                        self._emit(out, "spray_cadence", "all",
                                   f"快節奏密碼噴灑：{len(self.cadence)} 次失敗、{n} 個帳號，中位間隔 {g:.2f} 秒",
                                   {"failures": len(self.cadence), "users": n, "median_gap": round(g, 3)}, ts, None, credit="td_rhythm")
        c = self.r["account_guard"]
        if c["enabled"] and sync:
            ss = [s for t, s in qu if t >= ts - c["window"]]
            n = len(set(ss))
            camp = self.campaign is not None and ts - self.campaign <= c["window"]
            if n >= c["min_sources"] or (camp and len(ss) >= c["campaign_min_failures"]):
                why = f"帳號 {user} 遭 {n} 個來源嘗試" if n >= c["min_sources"] else f"分散式噴灑進行中，帳號 {user} 被嘗試"
                self._emit(out, "account_guard", "acct:" + user, why + "，暫時限制陌生來源登入此帳號",
                           {"user": user, "failures": len(ss), "sources": n, "campaign": camp, "service": service}, ts, None, account=user)
        return out

    # ---------- 連線 ----------
    def syn(self, ts, src, dport):
        if in_nets(src, self.allow):
            return []
        src = self._src(src)
        out = []
        self.bound()
        c, s = self.r["portscan"], self.r["slow_portscan"]
        q = self.ports[src]
        n = q.add(ts, dport, max(c["window"], s["window"]))
        if c["enabled"] and n >= c["min_ports"] and abs(ts - self.fired.get(("portscan", src), -1e18)) >= self.cool:
            ps = []
            for p, t in reversed(q.d.items()):
                if t < ts - c["window"]:
                    break
                ps.append(p)
            if len(ps) >= c["min_ports"]:
                self._emit(out, "portscan", src, f"連接埠掃描：{c['window']} 秒內碰了 {len(ps)} 個不同的埠（門檻 {c['min_ports']}）",
                           {"ports": len(ps), "sample": sorted(ps)[:10]}, ts, src)
        if s["enabled"] and n >= s["min_ports"] and not out:
            self._emit(out, "slow_portscan", src, f"慢速連接埠掃描：{s['window']} 秒內碰了 {n} 個不同的埠（門檻 {s['min_ports']}）",
                       {"ports": n}, ts, src)
        if self.ban_requires_handshake and not self.is_confirmed(src):
            for d in out:
                if d.get("action") == "temp_ban":
                    d["action"] = "rate_limit"
                    d["evidence"]["handshake_confirmed"] = False
        return out

    # ---------- 網頁 ----------
    def web(self, ts, src, path, status, precise=False, ua=""):
        if in_nets(src, self.allow):
            return []
        src = self._src(src)
        self._confirm(src, ts)
        out = []
        self.bound()
        low = unquote(unquote(path[:2000])).lower() if "%" in path else path[:2000].lower()
        bare = _norm_path(low.split("?", 1)[0])
        static = bare.endswith(self.static)
        if self.bait.get("token") and self.bait["token"] in path:
            return self.bait_used(ts, src, "web")
        if self.traps and any(bare.startswith(t) for t in self.traps):
            return self.trap(ts, src, path)
        name = bare.rsplit("/", 1)[-1][:100]
        if "." in name and any(e in name for e in self.r["webshell_file"]["extensions"]):
            self.seen_paths[src].append((ts, name))
        u = ua[:1000].lower() if ua else ""
        if ua:
            for claim, nets in self.claims:
                if self._on("forged_ua") and claim in u and not in_nets(src, nets):
                    self._emit(out, "forged_ua", src, f"自稱 {claim}，但來源不在其公告網段內", {"user_agent": ua[:200]}, ts, src)
        if self.robots and bare.startswith(self.robots):
            self._count(out, "robots", ts, src, "無視 robots.txt：{w} 秒內存取禁止路徑 {n} 次", {"path": path[:200]})
        if status in (400, 414, 431) or not path.startswith(("/", "http")) and path != "*":
            self._count(out, "bad_protocol", ts, src, "違反協定：{w} 秒內 {n} 個格式錯誤的請求", {"status": status})
        if status in (401, 403) and any(bare.startswith(p) for p in self.admin):
            self._count(out, "admin_probe", ts, src, "未經授權反覆存取管理區：{w} 秒內 {n} 次", {"path": path[:200]})

        # 來源：ThreatDefence web_artex_user_agent、web_artex_placeholder_probe_paths
        if self._on("agent_signature"):
            hit = next((x for x in self.uas if x in u), None) if u else None
            if hit:
                self._emit(out, "agent_signature", src, f"User-Agent 符合 AI 攻擊框架特徵「{hit}」（特徵可偽造）",
                           {"user_agent": ua[:200], "match": hit}, ts, src, credit="td_ua")
            else:
                hit = next((x for x in self.apaths if x in bare), None)
                if hit:
                    self._emit(out, "agent_signature", src, f"請求了 AI 攻擊框架的佔位探測路徑「{hit}」",
                               {"path": path[:200], "match": hit}, ts, src, credit="td_path")

        # 參考 CrowdSec http-probing：只算相異的非靜態路徑，並納入 403
        c, s = self.r["web_404"], self.r["slow_web_404"]
        if status in (403, 404) and not static:
            q = self.nf[src]
            total = q.add(ts, bare[:200], max(c["window"], s["window"]))
            if c["enabled"] and total >= c["warn_count"] and abs(ts - self.fired.get(("web_404", src), -1e18)) >= self.cool:
                n = 0
                for t in reversed(q.d.values()):
                    if t < ts - c["window"]:
                        break
                    n += 1
                if n >= c["ban_count"]:
                    self._emit(out, "web_404", src, f"路徑掃描：{c['window']} 秒內 {n} 個不同路徑回 404/403（封鎖門檻 {c['ban_count']}）",
                               {"count": n, "last": path[:200]}, ts, src)
                elif n >= c["warn_count"]:
                    self._emit(out, "web_404", "warn:" + src, f"疑似路徑掃描：{c['window']} 秒內 {n} 個不同路徑回 404/403（限速門檻 {c['warn_count']}）",
                               {"count": n, "last": path[:200]}, ts, src,
                               action="rate_limit" if c["action"] != "log" else "log")
            if s["enabled"] and total >= s["min_paths"]:
                self._emit(out, "slow_web_404", src, f"慢速路徑掃描：{s['window']} 秒內 {total} 個不同路徑回 404/403（門檻 {s['min_paths']}）",
                           {"count": total}, ts, src)
        c = self.r["web_probe"]
        if c["enabled"]:
            hit, credit = next((p for p in self.probe_pats if p in low), None), None
            # 比對方式參考 CrowdSec http-sensitive-files；只算失敗的請求，避免擋到正常下載
            if not hit and c["use_sensitive_list"] and status >= 400:
                hit, credit = next((p for p in sig.SENSITIVE_SUFFIXES if bare.endswith(p)), None), "cs_sens"
            if hit:
                q = self.probe[src]
                n = q.add(ts, low[:200], c["window"])
                if n >= c["min_hits"]:
                    self._emit(out, "web_probe", src, f"漏洞探測：{c['window']} 秒內探測 {n} 個不同的敏感路徑（門檻 {c['min_hits']}）",
                               {"hits": n, "paths": list(q.d)[:8]}, ts, src, credit=credit)
        if static:
            return out
        c = self.r["tempo_fast"]
        if c["enabled"]:
            q = self.reqs[src]; q.append((ts,)); _trim(q, ts, c["window"])
            if len(q) >= c["min_requests"]:
                self._emit(out, "tempo_fast", src, f"機器速度：{c['window']} 秒內 {len(q)} 個請求（門檻 {c['min_requests']}）。{HEURISTIC}",
                           {"requests": len(q)}, ts, src, heuristic=True)
        c = self.r["tempo_regular"]
        if c["enabled"]:
            q = self.times[src]; q.append(ts)
            if len(q) > c["min_intervals"] and abs(ts - self.fired.get(("tempo_regular", src), -1e18)) >= self.cool:
                iv = _gaps(list(q))
                mean = sum(iv) / len(iv)
                # 只有秒級時間戳時，間隔太短量不準，不判斷
                if mean >= (0.05 if precise else 2.0) and mean <= c["max_mean_interval"]:
                    cv = _cv(iv, mean)
                    if cv <= c["max_cv"]:
                        self._emit(out, "tempo_regular", src,
                                   f"機械節奏：連續 {len(iv)} 個間隔平均 {mean:.2f} 秒、變異係數 {cv:.3f}（門檻 {c['max_cv']}）。{HEURISTIC}",
                                   {"mean": round(mean, 3), "cv": round(cv, 4), "precise": precise}, ts, src, heuristic=True)
        # 來源：ThreatDefence metronomic request rate（原為 600 秒視窗、限定 ARTEX 的三種速率）。
        # 改為 120 秒、不限特定速率，並比較每 10 秒的請求量，容許抖動。
        c = self.r["tempo_sustained"]
        if c["enabled"]:
            sec, w, m = int(ts), int(c["window"]), self.secs[src]
            m[sec] = m.get(sec, 0) + 1
            while m and (next(iter(m)) <= sec - w - 1 or len(m) > w + 10):
                m.popitem(last=False)
            if abs(sec - self.checked.get(src, 0)) >= 10 and next(iter(m)) <= sec - w:
                self.checked[src] = sec
                per = [m.get(i, 0) for i in range(sec - w, sec)]
                slots = [sum(per[i:i + 5]) for i in range(0, w - 4, 5)]
                active = sum(1 for x in slots if x) / len(slots)
                if active >= c["min_active_ratio"]:
                    b = [sum(per[i:i + 10]) for i in range(0, w - 9, 10)]
                    mean = sum(b) / len(b)
                    cv = _cv(b, mean) if mean else 9e9
                    if cv <= c["max_bucket_cv"]:
                        self._emit(out, "tempo_sustained", src,
                                   f"持續穩定的請求量：{w} 秒內 {active:.0%} 的 5 秒區段都有請求，平均每秒 {mean / 10:.1f} 個。{HEURISTIC}",
                                   {"active_ratio": round(active, 2), "rps": round(mean / 10, 2), "cv": round(cv, 3)}, ts, src,
                                   credit="td_metro", heuristic=True)
        return out

    # ---------- 主機 ----------
    def proc(self, ts, pid, start, user, comm, argv, parents=(), stdio_net=False):
        out = []
        cmd = " ".join(argv)[:8000]
        prog = (os.path.basename(argv[0]).lstrip("-") if argv else comm).lower()
        comm_l = comm.lower()
        target = f"{pid}@{start}"
        ev = {"pid": pid, "user": user, "comm": comm, "cmdline": redact(cmd), "parents": list(parents[:3])}
        c = self.r["web_spawn"]
        ctx = sig.web_context(user, parents if c["use_parents"] else (), self.web_accounts)
        acct = user if user in self.web_accounts else None
        tg = {"kill_process": target, "cut_egress": acct}
        allowed = lambda cc: any(cmd.startswith(a) for a in cc["allow_cmdlines"])

        c = self.r["tunnel"]
        if c["enabled"] and not allowed(c):
            hit = tunnel_reason(comm_l, prog, argv, cmd, c["names"])
            if hit:
                why, credit, strong = hit
                strong = strong or bool(ctx) or c["propose_on_local_forward"]
                self._emit(out, "tunnel", target, f"疑似通道程式：{why}", ev, ts, targets=tg if strong else {}, credit=credit)
                return out
        c = self.r["reverse_shell"]
        if c["enabled"] and not allowed(c):
            credit = "falco_fd" if stdio_net and (comm_l in sig.SHELLS or prog in sig.SHELLS) else sig.reverse_shell(prog, cmd, bool(ctx))
            if credit:
                why = "shell 的標準輸入輸出接到網路連線" if credit == "falco_fd" else "命令列符合反彈 shell 特徵"
                self._emit(out, "reverse_shell", target, f"疑似反彈 shell：{why}", ev, ts, targets=tg, credit=credit)
                return out
        c = self.r["web_spawn"]
        if c["enabled"] and ctx and (comm_l in c["programs"] or prog in c["programs"]) and not allowed(c):
            who = f"網頁服務帳號 {user}" if ctx == "own" else f"服務程序（{' < '.join(parents[:3])}）底下的 {user}"
            credit = "sigma_web" if (comm_l in ("crontab", "ifconfig", "iptables", "netstat") and parents) else ctx
            self._emit(out, "web_spawn", target, f"{who} 啟動了 {comm}", ev, ts, targets=tg, credit=credit)
        return out

    def outbound(self, ts, user, dst, dport):
        out = []
        if not self._on("web_outbound") or user not in self.web_accounts:
            return out
        a = ipaddress.ip_address(dst)
        if a.is_loopback or in_nets(dst, self.out_allow):
            return out
        self._emit(out, "web_outbound", f"{user}>{dst}:{dport}", f"網頁服務帳號 {user} 主動連往 {dst} 埠 {dport}",
                   {"user": user, "dst": dst, "dport": dport}, ts, targets={"cut_egress": user})
        return out

    def newfile(self, ts, path, owner=None):
        out, c = [], self.r["webshell_file"]
        if not c["enabled"] or any(path.startswith(d.rstrip("/") + "/") for d in c["allow_dirs"]):
            return out
        name = os.path.basename(path).lower()
        exts = ["." + e for e in name.split(".")[1:]]
        hit = [e for e in exts if e in c["extensions"]]
        if hit:
            acct = owner if owner in self.web_accounts else (sorted(self.web_accounts)[0] if self.web_accounts else None)
            known = name in sig.ARTEX_FILES
            why = f"網站目錄出現 ARTEX 入侵事件中見過的 webshell 檔名 {name}" if known else \
                f"網站目錄出現新的可執行腳本（{hit[0]}），可能是 webshell；正常部署也會觸發"
            self._emit(out, "webshell_file", path, why, {"path": path, "owner": owner}, ts,
                       targets={"cut_egress": acct}, credit="td_jsp" if known else None)
        return out


def tunnel_reason(comm, prog, argv, cmd, names):
    """回傳 (理由, 出處, 是否強烈) 或 None。"""
    both = (comm.lower(), prog.lower())
    for n in both:
        for t in names:
            if n == t or n.startswith(t + "_") or n.startswith(t + "-") or n.startswith(t + "."):
                return f"程序名稱 {n} 符合 {t}", ("td_frp" if t == "frpc" else None), True
    hit = sig.tunnel_args(both, cmd)
    if hit:
        return hit[0], hit[1], True
    if any(n in ("ssh", "autossh") for n in both):
        f = sig.ssh_forwards(argv)
        if "R" in f:
            return "ssh 帶有 -R 反向轉送", None, True
        if f:
            return "ssh 帶有 " + "/".join("-" + x for x in sorted(f)) + " 轉送（管理者也常用）", None, False
    return None


_SECRET = re.compile(r"(?i)((?:pass(?:word|wd)?|token|secret|auth|key|pwd)[\w-]*[=: ]\s*)\S+")


def redact(cmd):
    cmd = _SECRET.sub(r"\1[遮蔽]", cmd[:1000])
    return re.sub(r"(://[^/:\s]+:)[^@\s]+@", r"\1[遮蔽]@", cmd)[:300]
