"""偵測規則。每條規則只吃事件、吐出可解釋的 Detection，不直接動系統。"""
import ipaddress, os, re, statistics
from collections import defaultdict, deque
from urllib.parse import unquote
from .util import in_nets, norm_ip

HEURISTIC = "啟發式判斷：只代表節奏像自動化程式，不是 AI 代理的證據；監控、API 用戶端、爬蟲也可能符合。"


class Detection(dict):
    def __init__(self, rule, key, reason, evidence, ts, src=None, action=None, proposals=(), **extra):
        super().__init__(rule=rule, key=key, reason=reason, evidence=evidence, ts=ts, src=src,
                         action=action, proposals=[list(p) for p in proposals], **extra)


def _trim(q, now, window):
    while q and q[0][0] < now - window:
        q.popleft()


def subnet_of(ip):
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 64}", strict=False))


class Detector:
    def __init__(self, cfg):
        self.r = cfg["rules"]
        self.cool = cfg["response"]["cooldown_seconds"]
        self.allow = [ipaddress.ip_network(n, strict=False) for n in cfg["admin_allowlist"]]
        self.out_allow = [ipaddress.ip_network(n, strict=False) for n in self.r["web_outbound"]["allow"]]
        self.fired = {}
        self.fail_src = defaultdict(deque)     # src -> (ts, user)
        self.fail_user = defaultdict(deque)    # user -> (ts, src)
        self.fail_all = deque()                # (ts, src, user)
        self.all_users, self.all_src = defaultdict(int), defaultdict(int)
        self.suspect = {}                      # src -> ts of last auth detection
        self.ports = defaultdict(deque)
        self.nf = defaultdict(deque)
        self.probe = defaultdict(deque)
        self.reqs = defaultdict(deque)
        self.times = defaultdict(lambda: deque(maxlen=self.r["tempo_regular"]["min_intervals"] + 1))
        self.probe_pats = [p.lower() for p in self.r["web_probe"]["patterns"]]
        self.web_accounts = set(cfg["host"]["web_accounts"])

    def _on(self, name):
        return self.r[name]["enabled"]

    def _emit(self, out, rule, key, reason, ev, ts, src=None, action=None, targets=None, **extra):
        k = (rule, key)
        if k in self.fired and ts - self.fired[k] < self.cool:
            return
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
        out.append(Detection(rule, key, reason, ev, ts, src, action or cfg["action"], props, **extra))

    def forget(self, src):
        """解除封鎖後清掉該來源的計數，讓它重新開始。"""
        for d in (self.fail_src, self.ports, self.nf, self.probe, self.reqs, self.times):
            d.pop(src, None)
        self.suspect.pop(src, None)
        for k in [k for k in self.fired if k[1] == src or k[1].endswith(":" + src)]:
            del self.fired[k]

    def gc(self, now):
        horizon = max([v.get("window", 0) for v in self.r.values()] + [self.cool])
        for d in (self.fail_src, self.fail_user, self.ports, self.nf, self.probe, self.reqs):
            for k in [k for k, q in d.items() if not q or q[-1][0] < now - horizon]:
                del d[k]
        for k in [k for k, q in self.times.items() if not q or q[-1] < now - horizon]:
            del self.times[k]
        self.fired = {k: t for k, t in self.fired.items() if t >= now - self.cool}
        self.suspect = {k: t for k, t in self.suspect.items() if t >= now - horizon}

    # ---------- 登入 ----------
    def auth(self, ts, src, user, ok, service="ssh"):
        out = []
        if in_nets(src, self.allow):
            return out
        user = user[:128]
        sa = self.r["success_after_attack"]
        if ok:
            if sa["enabled"]:
                q = self.fail_user.get(user, deque())
                _trim(q, ts, sa["window"])
                hot = src in self.suspect and ts - self.suspect[src] <= sa["window"]
                if hot or len(q) >= sa["min_user_failures"]:
                    why = "來源剛觸發登入攻擊規則" if hot else f"此帳號在 {sa['window']} 秒內失敗 {len(q)} 次"
                    self._emit(out, "success_after_attack", f"{user}:{src}", f"攻擊後登入成功：{why}",
                               {"user": user, "service": service, "prior_failures": len(q), "suspect_source": hot},
                               ts, src, targets={"lock_account": user if service == "ssh" else None})
            return out

        keep = max(self.r[n]["window"] for n in ("spray_single", "bruteforce", "lockout_guard", "success_after_attack"))
        qs, qu = self.fail_src[src], self.fail_user[user]
        qs.append((ts, user)); qu.append((ts, src))
        _trim(qs, ts, keep); _trim(qu, ts, keep)

        c = self.r["spray_single"]
        if c["enabled"]:
            us = [u for t, u in qs if t >= ts - c["window"]]
            n, avg = len(set(us)), len(us) / len(set(us))
            if n >= c["min_users"] and avg <= c["max_avg_per_user"]:
                self.suspect[src] = ts
                self._emit(out, "spray_single", src,
                           f"密碼噴灑：{c['window']} 秒內同一來源試了 {n} 個帳號（門檻 {c['min_users']}），平均每個 {avg:.1f} 次",
                           {"users": n, "failures": len(us), "service": service, "sample": sorted(set(us))[:5]}, ts, src)
        c = self.r["bruteforce"]
        if c["enabled"]:
            n = sum(1 for t, _ in qs if t >= ts - c["window"])
            if n >= c["min_failures"]:
                self.suspect[src] = ts
                self._emit(out, "bruteforce", src, f"暴力破解：{c['window']} 秒內失敗 {n} 次（門檻 {c['min_failures']}）",
                           {"failures": n, "service": service}, ts, src)
        c = self.r["lockout_guard"]
        if c["enabled"]:
            ss = [s for t, s in qu if t >= ts - c["window"]]
            if len(ss) >= c["trigger_failures"] and ss.count(src) < c["min_source_failures"]:
                self._emit(out, "lockout_guard", "acct:" + user,
                           f"帳號 {user} 已從 {len(set(ss))} 個來源失敗 {len(ss)} 次；來源太分散，只警示不封鎖",
                           {"user": user, "failures": len(ss), "sources": len(set(ss)), "service": service}, ts, None, action="log")
            if len(ss) >= c["trigger_failures"] and ss.count(src) >= c["min_source_failures"]:
                self.suspect[src] = ts
                self._emit(out, "lockout_guard", src,
                           f"鎖帳號前攔截：帳號 {user} 已失敗 {len(ss)} 次（假設 {c['assumed_lockout']} 次鎖住），先封來源",
                           {"user": user, "failures": len(ss), "from_source": ss.count(src), "service": service}, ts, src)
        c = self.r["spray_distributed"]
        if c["enabled"]:
            self.fail_all.append((ts, src, user))
            users, per = self.all_users, self.all_src
            users[user] += 1; per[src] += 1
            while self.fail_all[0][0] < ts - c["window"]:
                _, s0, u0 = self.fail_all.popleft()
                for d, k in ((users, u0), (per, s0)):
                    d[k] -= 1
                    if not d[k]:
                        del d[k]
            if len(users) >= c["min_users"]:
                avg = len(self.fail_all) / len(users)
                if len(users) >= c["min_users"] and len(per) >= c["min_sources"] and avg <= c["max_avg_per_user"]:
                    ev = {"users": len(users), "sources": len(per), "failures": len(self.fail_all), "service": service}
                    why = f"分散式密碼噴灑：{c['window']} 秒內 {len(per)} 個來源試了 {len(users)} 個帳號"
                    self._emit(out, "spray_distributed", "campaign", why, ev, ts, None, action="log")
                    fresh = ("spray_distributed", "campaign") not in self.fired or self.fired[("spray_distributed", "campaign")] == ts
                    for s, n in (per.items() if fresh else ((src, per[src]),)):
                        if n >= c["min_source_failures"]:
                            self.suspect[s] = ts
                            self._emit(out, "spray_distributed", s, why + f"；此來源失敗 {n} 次", ev, ts, s)
                    nets = defaultdict(int)
                    for s in per:
                        nets[subnet_of(s)] += 1
                    for net, n in nets.items():
                        if n >= c["subnet_min_sources"]:
                            self._emit(out, "spray_distributed", "net:" + net, why + f"；其中 {n} 個來自 {net}",
                                       {**ev, "subnet_sources": n}, ts, None, action="log", targets={"block_subnet": net})
        return out

    # ---------- 連線 ----------
    def syn(self, ts, src, dport):
        c = self.r["portscan"]
        if not c["enabled"] or in_nets(src, self.allow):
            return []
        out, q = [], self.ports[src]
        q.append((ts, dport)); _trim(q, ts, c["window"])
        if len(q) > 5000:
            q.popleft()
        if len(q) >= c["min_ports"]:
            ps = {p for _, p in q}
            if len(ps) >= c["min_ports"]:
                self._emit(out, "portscan", src, f"連接埠掃描：{c['window']} 秒內碰了 {len(ps)} 個不同的埠（門檻 {c['min_ports']}）",
                           {"ports": len(ps), "sample": sorted(ps)[:10]}, ts, src)
        return out

    # ---------- 網頁 ----------
    def web(self, ts, src, path, status, precise=False):
        if in_nets(src, self.allow):
            return []
        out = []
        c = self.r["web_404"]
        if c["enabled"] and status == 404:
            q = self.nf[src]; q.append((ts,)); _trim(q, ts, c["window"])
            if len(q) >= c["ban_count"]:
                self._emit(out, "web_404", src, f"路徑掃描：{c['window']} 秒內 {len(q)} 次 404（封鎖門檻 {c['ban_count']}）",
                           {"count": len(q), "last": path[:200]}, ts, src)
            elif len(q) >= c["warn_count"]:
                self._emit(out, "web_404", "warn:" + src, f"疑似路徑掃描：{c['window']} 秒內 {len(q)} 次 404（限速門檻 {c['warn_count']}）",
                           {"count": len(q), "last": path[:200]}, ts, src,
                           action="rate_limit" if c["action"] != "log" else "log")
        c = self.r["web_probe"]
        if c["enabled"]:
            low = unquote(unquote(path[:2000])).lower()
            hit = next((p for p in self.probe_pats if p in low), None)
            if hit:
                q = self.probe[src]; q.append((ts, hit)); _trim(q, ts, c["window"])
                if len(q) >= c["min_hits"]:
                    self._emit(out, "web_probe", src, f"漏洞探測：{c['window']} 秒內命中 {len(q)} 次已知探測路徑（門檻 {c['min_hits']}）",
                               {"hits": len(q), "patterns": sorted({h for _, h in q})[:8]}, ts, src)
        c = self.r["tempo_fast"]
        bare = path.split("?", 1)[0].lower()
        if bare.endswith(tuple(c["ignore_suffixes"])):
            return out
        if c["enabled"]:
            q = self.reqs[src]; q.append((ts,)); _trim(q, ts, c["window"])
            if len(q) >= c["min_requests"]:
                self._emit(out, "tempo_fast", src, f"機器速度：{c['window']} 秒內 {len(q)} 個請求（門檻 {c['min_requests']}）。{HEURISTIC}",
                           {"requests": len(q)}, ts, src, heuristic=True)
        c = self.r["tempo_regular"]
        if c["enabled"]:
            q = self.times[src]; q.append(ts)
            if len(q) > c["min_intervals"]:
                iv = [b - a for a, b in zip(q, list(q)[1:])]
                mean = statistics.fmean(iv)
                # 只有秒級時間戳時，間隔太短量不準，不判斷
                if mean >= (0.05 if precise else 2.0) and mean <= c["max_mean_interval"]:
                    cv = statistics.pstdev(iv) / mean
                    if cv <= c["max_cv"]:
                        self._emit(out, "tempo_regular", src,
                                   f"機械節奏：連續 {len(iv)} 個間隔平均 {mean:.2f} 秒、變異係數 {cv:.3f}（門檻 {c['max_cv']}）。{HEURISTIC}",
                                   {"mean": round(mean, 3), "cv": round(cv, 4), "precise": precise}, ts, src, heuristic=True)
        return out

    # ---------- 主機 ----------
    def proc(self, ts, pid, start, user, comm, argv):
        out = []
        cmd = " ".join(argv)
        prog = os.path.basename(argv[0]).lstrip("-") if argv else comm
        target = f"{pid}@{start}"
        ev = {"pid": pid, "user": user, "comm": comm, "cmdline": redact(cmd)}
        c = self.r["tunnel"]
        if c["enabled"] and not any(cmd.startswith(a) for a in c["allow_cmdlines"]):
            why = tunnel_reason(comm, prog, argv, c["names"])
            if why:
                self._emit(out, "tunnel", target, f"疑似通道程式：{why}", ev, ts, targets={"kill_process": target})
                return out
        c = self.r["web_spawn"]
        if c["enabled"] and user in self.web_accounts and (comm in c["programs"] or prog in c["programs"]):
            if not any(cmd.startswith(a) for a in c["allow_cmdlines"]):
                self._emit(out, "web_spawn", target, f"網頁服務帳號 {user} 啟動了 {comm}", ev, ts,
                           targets={"kill_process": target, "cut_egress": user})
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
            self._emit(out, "webshell_file", path, f"網站目錄出現新的可執行腳本（{hit[0]}），可能是 webshell；正常部署也會觸發",
                       {"path": path, "owner": owner}, ts, targets={"cut_egress": acct})
        return out


def tunnel_reason(comm, prog, argv, names):
    for n in (comm.lower(), prog.lower()):
        for t in names:
            if n == t or n.startswith(t + "_") or n.startswith(t + "-") or n.startswith(t + "."):
                return f"程序名稱 {n} 符合 {t}"
    if "ssh" in (comm, prog) or "autossh" in (comm, prog):
        for a in argv[1:]:
            if re.fullmatch(r"-[46AaCfGgKkMNnqsTtVvXxYy]*R.*", a) or a.lower().startswith(("-oremoteforward", "remoteforward")):
                return "ssh 帶有 -R 反向轉送"
    return None


_SECRET = re.compile(r"(?i)((?:pass(?:word|wd)?|token|secret|auth|key|pwd)[\w-]*[=: ]\s*)\S+")


def redact(cmd):
    cmd = _SECRET.sub(r"\1[遮蔽]", cmd[:1000])
    return re.sub(r"(://[^/:\s]+:)[^@\s]+@", r"\1[遮蔽]@", cmd)[:300]
