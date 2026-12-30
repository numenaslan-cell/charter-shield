"""charter-shield 指令列。"""
import argparse, json, os, shutil, socket, subprocess, sys, time
from pathlib import Path
from . import VERSION, config, hardware, integrity, jitter, perfmon, priv_helper, proxy
from .auditlog import AuditLog, LogError
from .daemon import Paths
from .util import CONFUSABLE_WARNING, has_confusable, safe_display


def _json(o):
    """保留中文，但把隱形與同形字元寫成 JSON 跳脫碼。"""
    out = []
    for ch in json.dumps(o, ensure_ascii=False):
        out.append(ch if ord(ch) < 128 or safe_display(ch) == ch else json.dumps(ch)[1:-1])
    return "".join(out)

P = Paths()


def call(**req):
    req["by"] = os.environ.get("SUDO_USER") or "root"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(70)
    try:
        s.connect(P.ctl)
    except OSError:
        sys.exit("連不上 charter-shield 服務（需要 root，且服務要在執行中）")
    s.sendall((json.dumps(req) + "\n").encode())
    buf = []
    while not buf or not buf[-1].endswith(b"\n"):
        d = s.recv(65536)
        if not d:
            break
        buf.append(d)
    s.close()
    if not buf:
        sys.exit("charter-shield 沒有回應")
    return json.loads(b"".join(buf))


def done(r):
    print(safe_display(r["msg"]))
    return 0 if r["ok"] else 1


def show_pending(p):
    left = int(p["expires"] - time.time())
    print(f"[{p['id']}] {p['action']} → {safe_display(p['target'])}（剩 {left} 秒，逾時不執行）")
    print(f"    理由：{safe_display(p['reason'])}")
    ev = json.dumps(p.get("evidence") or {}, ensure_ascii=False)
    if has_confusable(str(p["target"]) + ev) or "\\u" in p["reason"] or "\\u" in p["phrase"]:
        print("    " + CONFUSABLE_WARNING)
    if p.get("evidence"):
        print(f"    證據：{safe_display(ev, 200000)}")   # 審批畫面不截斷，清理清單要看得到全部


def cmd_status(a):
    s = call(cmd="status")
    if a.json:
        print(_json(s)); return 0
    print(f"Charter Shield {s['version']}｜模式 {s['mode']}｜已執行 {s['uptime']} 秒｜紀錄 {s['log_rows']} 筆")
    print("來源：" + ", ".join(s["sources"]))
    print("事件數：" + (", ".join(f"{k}={v}" for k, v in s["events"].items()) or "0"))
    for e in s["integrity_errors"]:
        print("完整性錯誤：" + e)
    now = time.time()
    for title, m in (("暫時封鎖", s["bans"]), ("限速", s["rate_limited"]), ("暫停登入", s["login_holds"]), ("帳號保護", s["guarded_accounts"])):
        print(f"{title}（{len(m)}）：" + ", ".join(f"{safe_display(k, 128)}({int(v - now)}s)" for k, v in m.items()))
    print(f"永久／網段封鎖（{len(s['permanent'])}）：" + ", ".join(s["permanent"]))
    print("已切斷對外連線：" + (", ".join(s["egress_cut"]) or "無"))
    print("連外管制：" + ("; ".join(f"{u} 只允許 {', '.join(v) or '（無）'}" for u, v in s["egress"].items()) or "未啟用"))
    if s.get("storm"):
        print("分散式攻擊模式：" + ", ".join(f"{k}({int(v - now)}s)" for k, v in s["storm"].items() if v > now) + "（unban <服務名> 可解除）")
    print("已鎖定帳號：" + (", ".join(s["locked"]) or "無"))
    summ = s.get("pending_summary") or {}
    if summ:
        parts = [f"{k} x{v['requests']}" + (f"（合併 {v['total_events']} 筆）" if v["total_events"] > v["requests"] else "") for k, v in summ.items()]
        print("待審摘要：" + "、".join(parts))
    print(f"待審（{len(s['pending'])}）")
    for p in s["pending"]:
        show_pending(p)
    return 0


def cmd_approve(a):
    p = next((x for x in call(cmd="status")["pending"] if x["id"] == a.id), None)
    if not p:
        print("沒有這筆待審請求"); return 1
    phrase = a.confirm
    if phrase is None:
        show_pending(p)
        try:
            phrase = input(f"放行請逐字輸入「{p['phrase']}」，其他都算拒絕：")
        except EOFError:
            phrase = ""
    return done(call(cmd="approve", id=a.id, phrase=phrase))


def cmd_verify(a):
    try:
        rows = AuditLog(a.dir or P.state, create=False).rows()
    except (LogError, OSError) as e:
        print(f"FAIL {e}"); return 1
    head = rows[-1]["mac"] if rows else ""
    if a.anchor:
        n, _, m = a.anchor.partition(":")
        if not (n.isascii() and n.isdigit()) or not 0 < int(n) <= len(rows) or rows[int(n) - 1]["mac"] != m:
            print("FAIL 與外部保存的鏈頭不符"); return 1
    print(f"OK {len(rows)} 筆紀錄驗證通過 head={len(rows)}:{head}")
    return 0


def cmd_events(a):
    rows = AuditLog(P.state, create=False).rows()
    if a.event:
        rows = [r for r in rows if r["event"] == a.event]
    for r in rows[-a.n:]:
        print(json.dumps(r, ensure_ascii=True) if a.json else f"#{r['n']} {r['time'][:19]}Z {r['event']} {safe_display(json.dumps(r['data'], ensure_ascii=False), 600)}")
    return 0


def cmd_doctor(a):
    c = {"PASS": 0, "WARN": 0, "FAIL": 0}
    def say(level, msg):
        c[level] += 1; print(f"{level} {msg}")
    print("===== Charter Shield Doctor 自我檢查 =====")
    say("PASS" if sys.version_info >= (3, 11) else "FAIL", f"Python {sys.version.split()[0]}")
    installed = os.path.exists(P.conf) or os.path.exists(P.pin)
    errs = integrity.check(pin=P.pin if installed else None)
    for e in errs:
        say("FAIL", e)
    if not errs:
        say("PASS", f"規則文件與 {len(integrity.bound_files())} 個執行檔的 SHA-256 綁定一致" + ("（含安裝時釘選的文件雜湊）" if installed else "（尚未安裝，無釘選值）"))
    say("PASS" if shutil.which("nft") else "FAIL", "nftables")
    if not installed:
        say("WARN", "尚未安裝")
    else:
        cfg = None
        try:
            cfg = config.load(P.conf); say("PASS", f"設定檔有效，模式 {cfg['mode']}")
        except Exception as e:
            say("FAIL", f"設定檔：{e}")
        bad = [f for f in integrity.bound_files() + ["CONSTITUTION.md"]
               if (config.ROOT / f).exists() and ((config.ROOT / f).stat().st_uid != 0 or (config.ROOT / f).stat().st_mode & 0o022)]
        say("FAIL" if bad else "PASS", "程式檔權限" + (f"不安全：{bad}" if bad else "正確（root 擁有，他人不可寫）"))
        if cfg:
            say("PASS" if cfg["admin_allowlist"] else "WARN", "管理者白名單：" + (", ".join(cfg["admin_allowlist"]) or "空"))
            if cfg["hooks"]["fail_mode"] == "open":
                say("WARN", "掛勾為 fail-open：憲盾停止時登入檢查會直接放行。可在設定檔把 hooks.fail_mode 改為 closed；屆時白名單、本機與監看模式仍放行，nginx 請改用 deploy/nginx-shield-failclosed.conf")
            else:
                say("PASS", "掛勾為 fail-closed")
            pam = [f.name for f in Path("/etc/pam.d").glob("*") if f.is_file() and "charter-shield-pam" in f.read_text(errors="replace")]
            say("PASS" if pam else "WARN", "PAM 掛勾" + ("已接上：" + ", ".join(pam) if pam else "未接上"))
            import pwd
            for u in cfg["deception"]["honey_accounts"]:
                try:
                    pwd.getpwnam(u); say("FAIL", f"誘餌帳號 {u} 是真實帳號")
                except KeyError:
                    pass
            if cfg["lights"]["retention"]["enabled"]:
                say("WARN", f"已啟用保存期限：閒置 {cfg['lights']['retention']['days']} 天的來源紀錄會被捨棄")
            if cfg["shielding"]["shared"]["hook_only"]:
                say("WARN", "暫時封鎖只在掛勾執行，沒接掛勾的服務不受保護")
            for name, label in (("pwfp.key", "密碼指紋金鑰"), ("key", "紀錄金鑰"), ("callback.key", "回呼金鑰"), ("", "狀態目錄")):
                k = os.path.join(P.state, name)
                if os.path.lexists(k):
                    st = os.lstat(k)
                    good = st.st_uid == 0 and not st.st_mode & 0o077 and not os.path.islink(k)
                    say("PASS" if good else "FAIL", label + "權限" + ("正確" if good else "過寬"))
            if pam and cfg["shielding"]["storm"]["enabled"]:
                pw = sshd_password_auth()
                if pw is False:
                    say("PASS", "sshd 僅允許金鑰登入（已關閉密碼登入）；分散式攻擊模式的密碼鎖定對金鑰登入不適用")
                else:
                    say("WARN", "sshd 仍允許密碼登入，建議執行 charter-shield harden --ssh-keys-only（改為僅金鑰登入後，分散式攻擊模式的密碼鎖定即不適用）" + ("" if pw else "（無法確認 sshd 設定）"))
            if cfg["mode"] == "monitor":
                say("WARN", "目前是監看模式，不會實際封鎖")
            if not any(os.path.exists(f) for f in cfg["sources"]["web_logs"]):
                say("WARN", "找不到任何網頁存取紀錄")
            if cfg["sources"]["ssh"] == "file" and not os.path.exists(cfg["sources"]["auth_log"]):
                say("FAIL", "找不到 " + cfg["sources"]["auth_log"])
        try:
            say("PASS", f"HMAC 紀錄鏈完整（{len(AuditLog(P.state, create=False).rows())} 筆）")
        except Exception as e:
            say("FAIL", f"HMAC 紀錄鏈：{e}")
        up = subprocess.run(["systemctl", "is-active", "--quiet", "charter-shield"]).returncode == 0
        say("PASS" if up else "FAIL", "charter-shield 服務" + ("執行中" if up else "未執行"))
        if shutil.which("nft"):
            has = subprocess.run(["nft", "list", "table", "inet", "charter_shield"], capture_output=True).returncode == 0
            say("PASS" if has else "FAIL", "nft 規則表 inet charter_shield " + ("存在" if has else "不存在"))
        if up:
            try:
                s = call(cmd="status")
                say("PASS", "事件來源：" + ", ".join(s["sources"]))
                from .firewall import Egress
                import pwd
                rules = Egress(cfg).listing() if cfg else ""
                if not s["egress"]:
                    say("WARN", "網頁服務帳號的連外管制未啟用")
                for u in s["egress"]:
                    good = f"shield-egress-{pwd.getpwnam(u).pw_uid}" in rules
                    say("PASS" if good else "FAIL", f"{u} 連外管制" + ("生效中" if good else "規則遺失"))
                    if good:
                        egress_probe(cfg, u, s["egress"][u], say)
                        import glob
                        pw = pwd.getpwnam(u)
                        for so in Egress(cfg).socks() if cfg["egress"]["block_dns"] else ():
                            rc = subprocess.run(["setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--clear-groups", "test", "-w", so]).returncode
                            say("PASS" if rc else "FAIL", f"{u} " + ("不能" if rc else "仍能") + f"使用 {so}")
                if s["egress"]:
                    on = subprocess.run(["systemctl", "is-enabled", "--quiet", "charter-shield-egress"]).returncode == 0
                    say("PASS" if on else "FAIL", "連外管制開機還原" + ("已啟用" if on else "未啟用"))
                if cfg and cfg["hooks"].get("http_unix_socket"):
                    up_u = "http_unix:" + cfg["hooks"]["http_unix_socket"] in s["sources"]
                    say("PASS" if up_u else "FAIL", "auth_request Unix socket（SO_PEERCRED）：" + cfg["hooks"]["http_unix_socket"])
                if cfg and cfg["hooks"]["http_listen"]:
                    up2 = "http:" + cfg["hooks"]["http_listen"] in s["sources"]
                    say("WARN" if up2 else "FAIL", "舊版 TCP auth_request " + cfg["hooks"]["http_listen"] + " 仍啟用（本機其他帳號可呼叫，建議移轉至 Unix socket /run/charter-shield/auth.sock 後關閉 http_listen）")
                if "attrib:lineage-only" in s["sources"]:
                    say("WARN", "fanotify 無法使用，檔案歸屬只能推測")
                if "proc:poll" in s["sources"]:
                    say("WARN", "程序監看只能輪詢，短命程序容易漏掉")
            except Exception as e:
                say("FAIL", f"控制通道：{e}")
    if cfg:
        proxy.proxy_doctor(cfg, say)
        jitter.jitter_doctor(cfg, P.state, say)
        ps = cfg.get("privilege_split", {})
        if ps.get("enabled"):
            ok_p = os.path.exists(ps["helper_socket"])
            say("PASS" if ok_p else "FAIL", "權限拆分輔助程序：" + ("已連線" if ok_p else "找不到 " + ps["helper_socket"]))
        else:
            say("WARN", "權限拆分未啟用（目前以單一 root 行程執行；可啟用 charter-shield-helper.service 拆分特權）")
    hardware_doctor(say)
    print(f"DOCTOR SUMMARY pass={c['PASS']} warn={c['WARN']} fail={c['FAIL']}")
    return 1 if c["FAIL"] else 0


def probe_blocked(before, after, err):
    """網域更新會重建規則表並把計數歸零，此時改看送出是否被核心拒絕。"""
    if before is None or after is None:
        return False
    return after > before or (after <= before and "PermissionError" in err)


def egress_probe(cfg, u, allow, say):
    """以該帳號送一個空的 UDP 封包到文件專用位址，看拒絕計數有沒有增加。"""
    import ipaddress, pwd, re
    from .firewall import Egress
    pw = pwd.getpwnam(u)
    def count():
        m = re.search(r'counter packets (\d+) .*shield-egress-%d"' % pw.pw_uid, Egress(cfg).listing())
        return int(m[1]) if m else None
    for dst in ("192.0.2.254", "198.51.100.254", "203.0.113.254"):
        if any(ipaddress.ip_address(dst) in ipaddress.ip_network(n) for n in allow if "/" in n):
            continue
        rt = subprocess.run(["ip", "route", "get", dst], capture_output=True, text=True)
        if rt.returncode or rt.stdout.startswith(("broadcast", "local")):
            continue
        before = count()
        p = subprocess.run(["setpriv", f"--reuid={pw.pw_uid}", f"--regid={pw.pw_gid}", "--clear-groups", "python3", "-I", "-c",
                        f"import socket; socket.socket(2,2).sendto(b'',('{dst}',9))"], capture_output=True, text=True, cwd="/")
        after = count()
        good = probe_blocked(before, after, p.stderr)
        say("PASS" if good else "FAIL", f"實測 {u} 連往未允許位址" + ("被擋下" if good else "未被擋下"))
        return
    say("WARN", f"找不到可用的測試路由，略過 {u} 的連外實測")


def sshd_password_auth():
    """sshd 是否接受密碼類登入。回傳 True / False；無法判斷時回傳 None。"""
    exe = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
    if not exe:
        return None
    try:
        r = subprocess.run([exe, "-T"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode:
        return None
    vals = dict(line.split(None, 1) for line in r.stdout.splitlines() if len(line.split(None, 1)) == 2)
    pw, kb = vals.get("passwordauthentication"), vals.get("kbdinteractiveauthentication")
    if pw is None or kb is None:
        return None
    return pw == "yes" or kb == "yes"


def hardware_doctor(say, root=""):
    """硬體防線檢查。只警告，不因硬體狀態判定失敗；無法判定時明說。"""
    st, why = hardware.lockdown(root)
    say("PASS" if st == "locked" else "WARN", "電壓介面：" + why + ("" if st == "locked" else (f"；開機設定已包含 lockdown（{hardware.lockdown_configured(root)[1]}），重新開機後生效" if hardware.lockdown_configured(root)[0] else "；可用 charter-shield hardware --harden --lockdown 在開機參數加入 lockdown=integrity（重新開機後生效）")))
    bl, src = hardware.msr_blacklisted(root)
    say("PASS" if bl else "WARN", "msr 模組封鎖：" + (f"已設定（{src}）" if bl else "未設定（可用 charter-shield hardware --harden 加入）"))
    loaded, builtin = hardware.msr_loaded(root), hardware.msr_builtin(root)
    if builtin:
        say("WARN", "msr 驅動編進核心，modprobe 封鎖無效")
    elif loaded:
        say("WARN", "msr 模組目前已載入" + ("，封鎖要到下次開機才生效" if bl else ""))
    elif loaded is False:
        say("PASS", "msr 模組目前未載入")
    devs = hardware.msr_devices(root)
    say("WARN" if devs else "PASS", f"/dev/cpu/*/msr：" + (f"存在 {len(devs)} 個（{devs[0]} …）" if devs else "不存在"))
    m = hardware.microcode(root)
    say("PASS" if m["vendor"] else "WARN", f"CPU：{m['vendor'] or '無法判定'}｜{m['model'] or ''}｜微碼 {m['revision'] or '無法判定'}" + ("｜虛擬機" if m["virtual"] else ""))
    say("WARN" if m["plundervolt"] == "unknown" else "PASS", "Plundervolt 緩解（INTEL-SA-00289）：" + ("無法判定" if m["plundervolt"] == "unknown" else "不適用") + "，" + m["why"])
    ok, total, detail = hardware.edac(root)
    if ok:
        say("PASS", f"EDAC：可讀取修正錯誤計數，目前合計 {total}（{', '.join(f'{k}={v}' for k, v in detail.items())}）")
    else:
        say("WARN", "EDAC：找不到 /sys/devices/system/edac/mc/*/ce_count，無法偵測 Rowhammer 跡象（沒有 ECC 記憶體或驅動未載入）")
    try:
        pcfg = (config.load(P.conf) if os.path.exists(P.conf) else config.defaults())["hardware"]["perfmon"]
    except Exception:
        pcfg = None
    if pcfg is None:
        pass
    elif not pcfg["enabled"]:
        say("PASS", "可疑程序監看（perf 計數器）：未啟用（預設關閉；可在設定檔開啟 hardware.perfmon.enabled）")
    else:
        ok, why = perfmon.pmu_available()
        if ok:
            say("PASS", "可疑程序監看（perf 計數器）：已啟用，可讀取硬體計數器")
        else:
            say("WARN", "可疑程序監看（perf 計數器）：已啟用，但無法偵測（" + why + "）")


def cmd_hardware(a):
    if os.geteuid() != 0:
        print("需要 root"); return 1
    if a.harden:
        ok, msg = hardware.harden()
        print(msg)
        if ok:
            print("下次開機起 modprobe 不會載入 msr。已載入的模組不會被卸載。")
        if a.lockdown:
            lok, msgs = hardware.lockdown_step()
            for m in msgs:
                print(m)
            ok = ok and lok
        else:
            st, _ = hardware.lockdown()
            have, src = hardware.lockdown_configured()
            if st != "locked" and not have:
                print("未修改開機設定。要一併在開機參數加入 lockdown=integrity，請加上 --lockdown（會寫入 /etc/default/grub.d 並執行 update-grub，重新開機後生效）。")
            elif have and st != "locked":
                print(f"開機設定已包含 lockdown（{src}），重新開機後生效。")
        return 0 if ok else 1
    if a.lockdown:
        print("--lockdown 需搭配 --harden"); return 2
    c = {"PASS": 0, "WARN": 0, "FAIL": 0}
    def say(level, msg):
        c[level] += 1; print(f"{level} {msg}")
    hardware_doctor(say)
    return 0


def cmd_lights(a):
    r = call(cmd="lights", subject=a.subject)
    if "v" not in r:
        return done(r)
    if a.json:
        print(_json(r)); return 0
    print(f"{safe_display(r['subject'])}  V = {r['v']} {r['binary']}（左為位6） {r['codon']}")
    print("  轉譯：" + ("終止密碼子" if r["aa"] == "*" else f"胺基酸 {r['aa']}") + "（只作顯示）")
    for b in r["bits"]:
        print(f"  位{b['bit']} {b['name']}：" + ("亮" if b["on"] else "熄（紀錄 " + "、".join(map(str, b["refs"])) + "）"))
    print(f"  未豁免違規 {r['total']} 次" + ("，已達累犯" if r["recidivist"] else ""))
    if r["subject"].startswith("acct:"):
        print("  帳號燈號只供參考，不會永久關閉帳號")
    else:
        print("  存取：" + "  ".join(f"{k}={v}" for k, v in r["access"].items()))
    for h in r["history"]:
        print(f"  #{h['n']} {h['time'][:19]}Z 位{h['bit']} {h['rule']}：{safe_display(h['reason'], 120)}" + (f"（已豁免：{safe_display(h.get('waive_reason', ''))}）" if h["waived"] else ""))
    return 0


def cmd_proxy_refresh(a):
    cfg = config.load(P.conf)
    cf = cfg["proxy"]["cloudflare"]
    if not cf["enabled"]:
        print("proxy.cloudflare.enabled 為 false，無須更新")
        return 0
    cache = proxy.CloudflareCache(cf)
    ok, err = cache.refresh()
    if ok:
        print(f"已更新 Cloudflare IP 快取：{len(cache.nets)} 筆網段 -> {cache.cache_file}")
        return 0
    print(f"更新失敗（目前快取 {len(cache.nets)} 筆）：{err}", file=sys.stderr)
    return 1



def cmd_harden(a):
    if not a.ssh_keys_only:
        print("請指定強化項目，例如：charter-shield harden --ssh-keys-only", file=sys.stderr)
        return 2
    ok_k, msg_k = priv_helper.check_ssh_keys_prereq()
    if not ok_k:
        print("REFUSED " + msg_k, file=sys.stderr)
        return 1
    print("PASS " + msg_k)
    if not a.skip_live_test:
        # 確認本機 sshd 設定本身有效，且目前連線或金鑰認證可用
        t = subprocess.run(["sshd", "-t"], capture_output=True, text=True, timeout=10)
        if t.returncode != 0:
            print("REFUSED sshd -t 失敗，拒絕變更：" + t.stderr.strip()[:200], file=sys.stderr)
            return 1
        print("PASS sshd -t 語法檢查通過")
        j = subprocess.run(["journalctl", "-u", "ssh", "-u", "sshd", "--no-pager", "-o", "cat", "-g", "Accepted publickey"],
                           capture_output=True, text=True, timeout=30)
        hits = [l for l in j.stdout.splitlines() if "Accepted publickey" in l]
        if not hits:
            print("REFUSED 系統日誌中找不到成功的 SSH 金鑰登入紀錄（Accepted publickey），無法確認金鑰登入可用，拒絕關閉密碼登入", file=sys.stderr)
            return 1
        print(f"PASS 系統日誌中有 {len(hits)} 筆成功的金鑰登入紀錄")
    return done(call(cmd="request", action="ssh_keys_only", target="sshd",
                     reason="管理者請求關閉 SSH 密碼登入、改為僅金鑰登入（" + msg_k + "）"))


def cmd_rotate_log(a):
    try:
        return done(call(cmd="rotate_log"))
    except Exception:
        log = AuditLog(P.state, create=True)
        try:
            dst = log.rotate()
            print(f"已輪替至 {dst.name}" if dst else "目前紀錄為空，無須輪替")
            return 0
        finally:
            log.close()


def cmd_helper(a):
    cfg = config.load(P.conf)
    ps = cfg["privilege_split"]
    srv = priv_helper.PrivHelperServer(ps["helper_socket"], cfg, ps["service_user"], ps["service_group"])
    srv.serve()
    return 0


def cmd_egress_restore(a):
    """開機時在 daemon 之前，依紀錄還原連外管制。"""
    from .firewall import Egress
    from .gate import Gate, Host
    from .firewall import NullFirewall
    if not os.path.exists(P.state + "/key"):
        return 0
    cfg = config.load(P.conf)
    if cfg["mode"] != "enforce":
        return 0
    Gate(cfg, AuditLog(P.state, create=False), NullFirewall(), Host(), mode="enforce", egress=Egress(cfg), replay_only_egress=True)
    return 0


def cmd_hook(a):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(P.hook)
    s.sendall((json.dumps({"ip": a.ip, "user": a.user, "success": a.result == "ok", "service": a.service}) + "\n").encode())
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="charter-shield", description=f"Charter Shield {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="前景執行常駐程式")
    x = sub.add_parser("status", help="狀態與待審清單"); x.add_argument("--json", action="store_true")
    sub.add_parser("doctor", help="自我檢查")
    x = sub.add_parser("hardware", help="硬體防線檢查"); x.add_argument("--harden", action="store_true", help="寫入 modprobe.d 封鎖 msr 模組")
    x.add_argument("--lockdown", action="store_true", help="搭配 --harden：在 grub 開機參數加入 lockdown=integrity（預設不做）")
    x = sub.add_parser("verify-log", help="驗證 HMAC 紀錄鏈"); x.add_argument("--dir"); x.add_argument("--anchor", help="外部保存的 N:MAC")
    x = sub.add_parser("events", help="查看紀錄"); x.add_argument("-n", type=int, default=20); x.add_argument("--event"); x.add_argument("--json", action="store_true")
    x = sub.add_parser("approve", help="批准高風險動作"); x.add_argument("id"); x.add_argument("--confirm")
    x = sub.add_parser("deny", help="拒絕高風險動作"); x.add_argument("id")
    x = sub.add_parser("unban", help="解除封鎖、斷網或鎖帳號"); x.add_argument("target")
    x = sub.add_parser("request", help="手動提出高風險動作"); x.add_argument("action", choices=config.HIGH_RISK); x.add_argument("target"); x.add_argument("--reason")
    x = sub.add_parser("report-login", help="通用登入掛勾"); x.add_argument("ip"); x.add_argument("user"); x.add_argument("result", choices=["ok", "fail"]); x.add_argument("--service", default="web")
    x = sub.add_parser("egress-learn", help="查看學習到的連外目的地，或提出啟用"); x.add_argument("user", nargs="?")
    x = sub.add_parser("lights", help="六位元燈號"); x.add_argument("subject", help="IP 或 acct:帳號"); x.add_argument("--json", action="store_true")
    x = sub.add_parser("waive", help="豁免違規、恢復燈號"); x.add_argument("subject"); x.add_argument("which", help="all、bit1–bit6 或紀錄編號"); x.add_argument("--reason", required=True)
    sub.add_parser("egress-restore", help="開機還原連外管制")
    sub.add_parser("proxy-refresh", help="更新 Cloudflare IP 網段快取")
    x = sub.add_parser("harden", help="系統強化（需經審批）"); x.add_argument("--ssh-keys-only", action="store_true", help="關閉 SSH 密碼登入（先確認管理者公鑰可用）"); x.add_argument("--skip-live-test", action="store_true")
    sub.add_parser("rotate-log", help="輪替 HMAC 稽核紀錄（保留跨檔串鏈）")
    sub.add_parser("helper", help="啟動最小特權輔助程序（priv.sock）")
    a = ap.parse_args(argv)
    if a.cmd == "egress-learn":
        if a.user:
            return done(call(cmd="egress-learn", user=a.user))
        print(json.dumps(call(cmd="status")["learned"], indent=1)); return 0
    if a.cmd == "waive":
        return done(call(cmd="waive", subject=a.subject, which=a.which, reason=a.reason))
    if a.cmd == "run":
        from .daemon import main as run
        return run()
    if a.cmd == "deny":
        return done(call(cmd="deny", id=a.id))
    if a.cmd == "unban":
        return done(call(cmd="unban", target=a.target))
    if a.cmd == "request":
        return done(call(cmd="request", action=a.action, target=a.target, reason=a.reason))
    return {"status": cmd_status, "doctor": cmd_doctor, "verify-log": cmd_verify, "events": cmd_events,
            "approve": cmd_approve, "hardware": cmd_hardware, "lights": cmd_lights, "egress-restore": cmd_egress_restore, "proxy-refresh": cmd_proxy_refresh, "harden": cmd_harden, "rotate-log": cmd_rotate_log, "helper": cmd_helper, "report-login": cmd_hook}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
