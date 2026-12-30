"""nftables 後端。只用自己的 table inet charter_shield，不碰其他規則表（例如 Messiahs 的 aigate_egress）。"""
import ipaddress, json, subprocess

TABLE = "charter_shield"


def _v(x):
    return "6" if ":" in x else "4"


def _net(x):
    if "%" in str(x):
        raise ValueError("不接受帶介面範圍的位址")
    return str(ipaddress.ip_network(x, strict=False))


def _ip(x):
    if "%" in str(x):
        raise ValueError("不接受帶介面範圍的位址")
    return str(ipaddress.ip_address(x))


class Nft:
    def __init__(self, cfg):
        self.cfg = cfg

    def run(self, script):
        p = subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True, timeout=20)
        if p.returncode:
            raise RuntimeError("nft 失敗：" + p.stderr.strip()[:400])

    def exists(self):
        return subprocess.run(["nft", "list", "table", "inet", TABLE], capture_output=True, timeout=20).returncode == 0

    def ruleset(self, observe_uids, enforce=True):
        r = self.cfg["response"]
        allow = [_net(a) for a in self.cfg["admin_allowlist"]]
        L = [f"table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{"]
        for v, t in (("4", "ipv4_addr"), ("6", "ipv6_addr")):
            el = [a for a in allow if _v(a) == v]
            L.append(f" set allow{v} {{ type {t}; flags interval; auto-merge;" + (f" elements = {{ {', '.join(el)} }};" if el else "") + " }")
            bf = "interval,timeout" if v == "6" else "timeout"
            L.append(f" set ban{v} {{ type {t}; flags {bf}; }}")
            L.append(f" set slow{v} {{ type {t}; flags {bf}; }}")
            L.append(f" set meter{v} {{ type {t}; flags dynamic,timeout; timeout 60s; size 65535; }}")
            L.append(f" set sshm{v} {{ type {t}; flags dynamic,timeout; timeout 300s; size 65535; }}")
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
                key_expr = f"{f} saddr & ffff:ffff:ffff:ffff::" if (v == "6" and int(r.get("ipv6_prefix", 64)) == 64) else f"{f} saddr"
                L.append(f"  {f} saddr @slow{v} ct state new update @meter{v} {{ {key_expr} limit rate over {int(r['rate_limit_per_second'])}/second burst {int(r['rate_limit_burst'])} packets }} counter drop")
                sm = self.cfg["shielding"]["ssh_meter"]
                if sm["enabled"] and sm["ports"]:
                    ports = ", ".join(str(int(p)) for p in sm["ports"])
                    L.append(f"  tcp dport {{ {ports} }} ct state new update @sshm{v} {{ {key_expr} limit rate over {int(sm['per_minute'])}/minute burst {int(sm['burst'])} packets }} counter drop")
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
        addr = _net(ip) if "/" in str(ip) else _ip(ip)
        self._add("ban" + _v(ip), f"{addr} timeout {max(1, int(secs))}s")

    def slow(self, ip, secs):
        addr = _net(ip) if "/" in str(ip) else _ip(ip)
        self._add("slow" + _v(ip), f"{addr} timeout {max(1, int(secs))}s")

    def perm(self, net):
        self._add("perm" + _v(net), _net(net))

    def remove(self, kind, x):
        if kind not in ("ban", "slow", "perm"):
            raise ValueError(kind)
        return self._del(kind + _v(x), _net(x) if (kind == "perm" or "/" in str(x)) else _ip(x))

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


EGRESS = "charter_shield_egress"


SIDE_DOORS = [   # 會代查名稱或代為連外的本機服務（清單取自 Messiahs gate/egress.sh）
    ("systemd-resolved", "/run/systemd/resolve/io.systemd.*"), ("systemd-machined", "/run/systemd/machine/io.systemd.*"),
    ("nscd", "/run/nscd/socket"), ("unscd", "/run/nscd/socket"), ("avahi-daemon", "/run/avahi-daemon/socket"),
    ("sssd", "/var/lib/sss/pipes/nss"), ("sssd-nss", "/var/lib/sss/pipes/nss"),
    ("unbound", "/run/unbound.ctl"), ("unbound", "/run/unbound/*.ctl"),
    ("winbind", "/run/samba/winbindd/pipe"), ("winbind", "/run/winbindd/pipe"),
    ("connman", "/run/connman/*"), ("iwd", "/run/iwd/*"),
    ("systemd-networkd", "/run/systemd/netif/io.systemd.*"), ("systemd-hostnamed", "/run/systemd/io.systemd.Hostname"),
    ("snapd", "/run/snapd*.socket"), ("cups", "/run/cups/cups.sock"),
    ("postfix", "/var/spool/postfix/public/*"), ("postfix@-", "/var/spool/postfix/public/*"),
    ("tor", "/run/tor/*"), ("tor@default", "/run/tor/*"), ("cloud-init-main", "/run/cloud-init/share/*"),
    ("", "/run/ssh-unix-local/socket"), ("", "/run/dnsmasq/*.sock"), ("", "/run/dnsmasq/*.ctl"),
    ("", "/run/systemd/resolve/*.sock"), ("", "/run/privoxy/*.sock"), ("", "/run/squid/*.sock"),
]


def resolve(name):
    import socket
    try:
        return sorted({str(ipaddress.ip_address(x[4][0].split("%")[0])) for x in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)})
    except (OSError, ValueError):
        return []


class Egress:
    """網頁服務帳號預設禁止連外（改寫自 Messiahs gate/egress.sh）。獨立規則表，daemon 停止後仍有效。"""
    DROPIN = "/etc/systemd/system/systemd-resolved.service.d/charter-shield-egress.conf"
    DBUS = "/etc/dbus-1/system.d/charter-shield-egress.conf"
    CACHE = "/var/lib/charter-shield/egress-dns.json"

    def __init__(self, cfg):
        self.c = cfg["egress"]
        self.doors = SIDE_DOORS + [("", p) for p in self.c["extra_block_sockets"]]

    def socks(self):
        import glob, os, stat
        out = []
        for _, pat in self.doors:
            for s in glob.glob(pat):
                try:
                    if stat.S_ISSOCK(os.lstat(s).st_mode) and s not in out:
                        out.append(s)
                except OSError:
                    pass
        return out

    def expand(self, pol, fresh=True):
        """把網域展開成位址。解析失敗時沿用上次結果。"""
        import os
        try:
            with open(self.CACHE) as f:
                cache = json.load(f)
        except (OSError, ValueError):
            cache = {}
        if not isinstance(cache, dict):
            cache = {}
        out, used = {}, {}
        for uid, allow in pol.items():
            nets = set()
            for a in allow:
                try:
                    nets.add(_net(a)); continue
                except ValueError:
                    pass
                got = (resolve(a) if fresh or a not in cache else []) or cache.get(a, [])
                used[a] = got
                nets |= {_net(x) for x in got}
            out[uid] = nets
        if used != cache:
            try:
                fd = os.open(self.CACHE + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump(used, f)
                os.replace(self.CACHE + ".tmp", self.CACHE)
            except OSError:
                pass
        return out

    def ruleset(self, pol):
        L = [f"table inet {EGRESS}", f"delete table inet {EGRESS}", f"table inet {EGRESS} {{"]
        for uid, allow in sorted(pol.items()):
            for v, t in (("4", "ipv4_addr"), ("6", "ipv6_addr")):
                el = sorted(_net(a) for a in allow if _v(a) == v)
                L.append(f" set ok{int(uid)}_{v} {{ type {t}; flags interval; auto-merge;" + (f" elements = {{ {', '.join(el)} }};" if el else "") + " }")
        L.append(" chain out { type filter hook output priority -4; policy accept;")
        local = ", ".join(str(int(p)) for p in self.c["local_block_ports"])
        for uid in sorted(pol):
            uid = int(uid)
            m = f"  meta skuid {uid} ct direction original"
            if self.c["block_dns"]:
                L.append(f"  meta skuid {uid} meta l4proto {{ tcp, udp }} th dport {{ 53, 137, 853, 953, 5353, 5355 }} reject")
                L.append(f"  meta skuid {uid} ip daddr {{ 127.0.0.53, 127.0.0.54 }} reject")
            if local:
                L.append(f'{m} oif "lo" tcp dport {{ {local} }} counter reject')
            if self.c["allow_loopback"]:
                L.append(f'  meta skuid {uid} oif "lo" accept')
            L.append(f"{m} ip daddr @ok{uid}_4 accept")
            L.append(f"{m} ip6 daddr @ok{uid}_6 accept")
            L.append(f'{m} counter reject comment "shield-egress-{uid}"')
        return "\n".join(L + [" }", "}"]) + "\n"

    def _sh(self, *c):
        return subprocess.run(c, capture_output=True, text=True, timeout=30)

    def resolver(self, uids):
        import glob, os, re
        old = set()
        if os.path.exists(self.DROPIN):
            with open(self.DROPIN) as f:
                old = set(re.findall(r"u:(\d+):", f.read()))
        new = {str(int(u)) for u in uids} if self.c["block_dns"] else set()
        socks = self.socks()
        if new and socks and self._sh("sh", "-c", "command -v setfacl").returncode:
            raise RuntimeError("需要 setfacl 才能擋住本機代查服務（或把 egress.block_dns 設為 false）")
        for s in socks:
            for u in old - new:
                self._sh("setfacl", "-x", f"u:{u}", s)
            for u in new:
                if self._sh("setfacl", "-m", f"u:{u}:---", s).returncode:
                    raise RuntimeError("setfacl 失敗：" + s)
        files = {}
        if new:
            spec = ",".join(f"u:{u}:---" for u in sorted(new))
            units = {"systemd-resolved": []}
            for unit, pat in self.doors:
                if unit:
                    units.setdefault(unit, []).append(pat)
            for unit, pats in units.items():
                files[f"/etc/systemd/system/{unit}.service.d/charter-shield-egress.conf"] = (
                    f"[Service]\n# {spec}\nExecStartPost=+/bin/sh -c 'for s in {' '.join(pats)}; do [ -S \"$s\" ] && setfacl -m {spec} \"$s\"; done; true'\n")
            files[self.DBUS] = ('<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">\n<busconfig>\n'
                                + "".join(f'<policy user="{u}"><deny send_type="method_call"/><deny send_type="signal"/><deny own="*"/></policy>\n' for u in sorted(new)) + "</busconfig>\n")
        changed = False
        for f in glob.glob("/etc/systemd/system/*.service.d/charter-shield-egress.conf") + [self.DBUS]:
            if f not in files and os.path.exists(f):
                os.unlink(f); changed = True
        for f, t in files.items():
            if os.path.exists(f):
                with open(f) as fh:
                    if fh.read() == t:
                        continue
            os.makedirs(os.path.dirname(f), exist_ok=True)
            with open(f, "w") as fh:
                fh.write(t)
            os.chmod(f, 0o644); changed = True
        if changed:
            self._sh("systemctl", "daemon-reload")
            self._sh("systemctl", "reload", "dbus")

    def apply(self, pol, fresh=True):
        self.resolver(pol.keys())
        if not pol:
            if self.exists():
                Nft.run(self, f"delete table inet {EGRESS}\n")
            return
        Nft.run(self, self.ruleset(self.expand(pol, fresh)))

    def exists(self):
        return subprocess.run(["nft", "list", "table", "inet", EGRESS], capture_output=True, timeout=20).returncode == 0

    def listing(self):
        return subprocess.run(["nft", "list", "table", "inet", EGRESS], capture_output=True, text=True, timeout=20).stdout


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
