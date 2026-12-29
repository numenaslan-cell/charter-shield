"""nftables 後端。只用自己的 table inet agent_shield，不碰其他規則表（例如 Messiahs 的 aigate_egress）。"""
import ipaddress, json, subprocess

TABLE = "agent_shield"


def _v(x):
    return "6" if ":" in x else "4"


def _net(x):
    return str(ipaddress.ip_network(x, strict=False))


def _ip(x):
    return str(ipaddress.ip_address(x))


class Nft:
    def __init__(self, cfg):
        self.cfg = cfg

    def run(self, script):
        p = subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True, timeout=20)
        if p.returncode:
            raise RuntimeError("nft 失敗：" + p.stderr.strip()[:400])

    def exists(self):
        return subprocess.run(["nft", "list", "table", "inet", TABLE], capture_output=True).returncode == 0

    def ruleset(self, observe_uids, enforce=True):
        r = self.cfg["response"]
        allow = [_net(a) for a in self.cfg["admin_allowlist"]]
        L = [f"table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{"]
        for v, t in (("4", "ipv4_addr"), ("6", "ipv6_addr")):
            el = [a for a in allow if _v(a) == v]
            L.append(f" set allow{v} {{ type {t}; flags interval; auto-merge;" + (f" elements = {{ {', '.join(el)} }};" if el else "") + " }")
            L.append(f" set ban{v} {{ type {t}; flags timeout; }}")
            L.append(f" set slow{v} {{ type {t}; flags timeout; }}")
            L.append(f" set meter{v} {{ type {t}; flags dynamic,timeout; timeout 60s; size 65535; }}")
            L.append(f" set perm{v} {{ type {t}; flags interval; }}")
            L.append(f" set seen{v} {{ type {t} . inet_service . uid; flags dynamic,timeout; timeout 120s; size 4096; }}")
        L.append(" set cut { type uid; }")
        L.append(" chain input { type filter hook input priority -5; policy accept;")
        if enforce:
            L.append('  iif "lo" accept')
            for v, f in (("4", "ip"), ("6", "ip6")):
                L.append(f"  {f} saddr @allow{v} accept")
                L.append(f"  {f} saddr @perm{v} counter drop")
                L.append(f"  {f} saddr @ban{v} counter drop")
                L.append(f"  {f} saddr @slow{v} ct state new update @meter{v} {{ {f} saddr limit rate over {int(r['rate_limit_per_second'])}/second burst {int(r['rate_limit_burst'])} packets }} counter drop")
        L.append(" }")
        L.append(" chain output { type filter hook output priority -5; policy accept;")
        L.append('  oif "lo" accept')
        if enforce:
            L.append("  meta skuid @cut ct direction original counter reject")
        for u in observe_uids:
            u = int(u)
            L.append(f"  meta skuid {u} meta l4proto {{ tcp, udp }} ct state new ct direction original update @seen4 {{ ip daddr . th dport . {u} }}")
            L.append(f"  meta skuid {u} meta l4proto {{ tcp, udp }} ct state new ct direction original update @seen6 {{ ip6 daddr . th dport . {u} }}")
        L += [" }", "}"]
        return "\n".join(L) + "\n"

    def setup(self, observe_uids, enforce=True):
        self.run(self.ruleset(observe_uids, enforce))

    def teardown(self):
        if self.exists():
            self.run(f"delete table inet {TABLE}\n")

    def _add(self, s, el):
        self.run(f"add element inet {TABLE} {s} {{ {el} }}\n")

    def _del(self, s, el):
        try:
            self.run(f"delete element inet {TABLE} {s} {{ {el} }}\n")
            return True
        except RuntimeError:
            return False

    def ban(self, ip, secs):
        self._add("ban" + _v(ip), f"{_ip(ip)} timeout {max(1, int(secs))}s")

    def slow(self, ip, secs):
        self._add("slow" + _v(ip), f"{_ip(ip)} timeout {max(1, int(secs))}s")

    def perm(self, net):
        self._add("perm" + _v(net), _net(net))

    def remove(self, kind, x):
        return self._del(kind + _v(x), _net(x) if kind == "perm" else _ip(x))

    def cut(self, uid):
        self._add("cut", str(int(uid)))

    def uncut(self, uid):
        return self._del("cut", str(int(uid)))

    def elements(self, s):
        p = subprocess.run(["nft", "-j", "list", "set", "inet", TABLE, s], capture_output=True, text=True, timeout=20)
        if p.returncode:
            raise RuntimeError(p.stderr.strip()[:300])
        for o in json.loads(p.stdout)["nftables"]:
            if "set" in o:
                return [e["elem"]["val"] if isinstance(e, dict) and "elem" in e else e for e in o["set"].get("elem", [])]
        return []

    def observed(self):
        out = []
        for v in "46":
            for e in self.elements("seen" + v):
                dst, port, uid = e["concat"]
                out.append((dst, int(port), uid))
        return out


EGRESS = "agent_shield_egress"


class Egress:
    """網頁服務帳號預設禁止連外（改寫自 Messiahs gate/egress.sh）。獨立規則表，daemon 停止後仍有效。"""
    def __init__(self, cfg):
        self.c = cfg["egress"]

    def ruleset(self, pol):
        L = [f"table inet {EGRESS}", f"delete table inet {EGRESS}", f"table inet {EGRESS} {{",
             " chain out { type filter hook output priority -4; policy accept;"]
        for uid, allow in sorted(pol.items()):
            m = f"  meta skuid {int(uid)} ct direction original"
            if self.c["block_dns"]:
                L.append(f"  meta skuid {int(uid)} meta l4proto {{ tcp, udp }} th dport {{ 53, 137, 853, 953, 5353, 5355 }} reject")
                L.append(f"  meta skuid {int(uid)} ip daddr {{ 127.0.0.53, 127.0.0.54 }} reject")
            if self.c["allow_loopback"]:
                L.append(f'  meta skuid {int(uid)} oif "lo" accept')
            for a in sorted(allow):
                L.append(f"{m} {'ip6' if ':' in a else 'ip'} daddr {_net(a)} accept")
            L.append(f'{m} counter reject comment "shield-egress-{int(uid)}"')
        return "\n".join(L + [" }", "}"]) + "\n"

    # systemd-resolved 會用自己的帳號代查名稱，nft 擋不到，另以 ACL 與 D-Bus 政策限制
    SOCKS = "/run/systemd/resolve/io.systemd.*"
    DROPIN = "/etc/systemd/system/systemd-resolved.service.d/agent-shield-egress.conf"
    DBUS = "/etc/dbus-1/system.d/agent-shield-egress.conf"

    def _sh(self, *c):
        return subprocess.run(c, capture_output=True, text=True, timeout=30)

    def resolver(self, uids):
        import glob, os, re
        old = set()
        if os.path.exists(self.DROPIN):
            old = set(re.findall(r"u:(\d+):", open(self.DROPIN).read()))
        new = {str(int(u)) for u in uids} if self.c["block_dns"] else set()
        socks = glob.glob(self.SOCKS)
        if new and socks and self._sh("sh", "-c", "command -v setfacl").returncode:
            raise RuntimeError("需要 setfacl 才能擋住 systemd-resolved 代查（或把 egress.block_dns 設為 false）")
        for s in socks:
            for u in old - new:
                self._sh("setfacl", "-x", f"u:{u}", s)
            for u in new:
                if self._sh("setfacl", "-m", f"u:{u}:---", s).returncode:
                    raise RuntimeError("setfacl 失敗：" + s)
        if old == new and (not new or os.path.exists(self.DBUS)):
            return
        if new:
            spec = ",".join(f"u:{u}:---" for u in sorted(new))
            os.makedirs(os.path.dirname(self.DROPIN), exist_ok=True)
            files = {self.DROPIN: f"[Service]\nExecStartPost=+/bin/sh -c 'for s in {self.SOCKS}; do [ -S \"$s\" ] && setfacl -m {spec} \"$s\"; done; true'\n",
                     self.DBUS: '<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">\n<busconfig>\n'
                     + "".join(f'<policy user="{u}"><deny send_destination="org.freedesktop.resolve1"/></policy>\n' for u in sorted(new)) + "</busconfig>\n"}
            for f, t in files.items():
                with open(f, "w") as fh:
                    fh.write(t)
                os.chmod(f, 0o644)
        else:
            for f in (self.DROPIN, self.DBUS):
                if os.path.exists(f):
                    os.unlink(f)
        self._sh("systemctl", "daemon-reload")
        self._sh("systemctl", "reload", "dbus")

    def apply(self, pol):
        self.resolver(pol.keys())
        if not pol:
            if self.exists():
                Nft.run(self, f"delete table inet {EGRESS}\n")
            return
        Nft.run(self, self.ruleset(pol))

    def exists(self):
        return subprocess.run(["nft", "list", "table", "inet", EGRESS], capture_output=True).returncode == 0

    def listing(self):
        return subprocess.run(["nft", "list", "table", "inet", EGRESS], capture_output=True, text=True).stdout


class NullFirewall:
    """monitor 模式與單元測試用：只記在記憶體。"""
    def __init__(self, cfg=None):
        self.sets = {k: {} for k in ("ban", "slow", "perm", "cut")}

    def ban(self, ip, secs): self.sets["ban"][ip] = secs
    def slow(self, ip, secs): self.sets["slow"][ip] = secs
    def perm(self, net): self.sets["perm"][_net(net)] = True
    def remove(self, kind, x): return self.sets[kind].pop(_net(x) if kind == "perm" else x, None) is not None
    def cut(self, uid): self.sets["cut"][uid] = True
    def uncut(self, uid): return self.sets["cut"].pop(uid, None) is not None
    def apply(self, pol): self.pol = {k: set(v) for k, v in pol.items()}
