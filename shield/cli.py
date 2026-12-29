"""agent-shield 指令列。"""
import argparse, json, os, shutil, socket, subprocess, sys, time
from pathlib import Path
from . import VERSION, config, integrity
from .auditlog import AuditLog, LogError
from .daemon import Paths
from .util import safe_display

P = Paths()


def call(**req):
    req["by"] = os.environ.get("SUDO_USER") or "root"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(70)
    try:
        s.connect(P.ctl)
    except OSError:
        sys.exit("連不上 agent-shield 服務（需要 root，且服務要在執行中）")
    s.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        d = s.recv(65536)
        if not d:
            break
        buf += d
    return json.loads(buf)


def done(r):
    print(safe_display(r["msg"]))
    return 0 if r["ok"] else 1


def show_pending(p):
    left = int(p["expires"] - time.time())
    print(f"[{p['id']}] {p['action']} → {safe_display(p['target'])}（剩 {left} 秒，逾時不執行）")
    print(f"    理由：{safe_display(p['reason'])}")
    if p.get("evidence"):
        print(f"    證據：{safe_display(json.dumps(p['evidence'], ensure_ascii=False))}")


def cmd_status(a):
    s = call(cmd="status")
    if a.json:
        print(json.dumps(s, ensure_ascii=False)); return 0
    print(f"Agent Shield {s['version']}｜模式 {s['mode']}｜已執行 {s['uptime']} 秒｜紀錄 {s['log_rows']} 筆")
    print("來源：" + ", ".join(s["sources"]))
    print("事件數：" + (", ".join(f"{k}={v}" for k, v in s["events"].items()) or "0"))
    for e in s["integrity_errors"]:
        print("完整性錯誤：" + e)
    now = time.time()
    for title, m in (("暫時封鎖", s["bans"]), ("限速", s["rate_limited"]), ("暫停登入", s["login_holds"]), ("帳號保護", s["guarded_accounts"])):
        print(f"{title}（{len(m)}）：" + ", ".join(f"{k}({int(v - now)}s)" for k, v in m.items()))
    print(f"永久／網段封鎖（{len(s['permanent'])}）：" + ", ".join(s["permanent"]))
    print("已切斷對外連線：" + (", ".join(s["egress_cut"]) or "無"))
    print("已鎖定帳號：" + (", ".join(s["locked"]) or "無"))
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
        if not n.isdigit() or not 0 < int(n) <= len(rows) or rows[int(n) - 1]["mac"] != m:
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
    print("===== Agent Shield Doctor 自我檢查 =====")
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
        up = subprocess.run(["systemctl", "is-active", "--quiet", "agent-shield"]).returncode == 0
        say("PASS" if up else "FAIL", "agent-shield 服務" + ("執行中" if up else "未執行"))
        if shutil.which("nft"):
            has = subprocess.run(["nft", "list", "table", "inet", "agent_shield"], capture_output=True).returncode == 0
            say("PASS" if has else "FAIL", "nft 規則表 inet agent_shield " + ("存在" if has else "不存在"))
        if up:
            try:
                s = call(cmd="status")
                say("PASS", "事件來源：" + ", ".join(s["sources"]))
                if "proc:poll" in s["sources"]:
                    say("WARN", "程序監看只能輪詢，短命程序容易漏掉")
            except Exception as e:
                say("FAIL", f"控制通道：{e}")
    print(f"DOCTOR SUMMARY pass={c['PASS']} warn={c['WARN']} fail={c['FAIL']}")
    return 1 if c["FAIL"] else 0


def cmd_hook(a):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(P.hook)
    s.sendall((json.dumps({"ip": a.ip, "user": a.user, "success": a.result == "ok", "service": a.service}) + "\n").encode())
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="agent-shield", description=f"Agent Shield {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="前景執行常駐程式")
    x = sub.add_parser("status", help="狀態與待審清單"); x.add_argument("--json", action="store_true")
    sub.add_parser("doctor", help="自我檢查")
    x = sub.add_parser("verify-log", help="驗證 HMAC 紀錄鏈"); x.add_argument("--dir"); x.add_argument("--anchor", help="外部保存的 N:MAC")
    x = sub.add_parser("events", help="查看紀錄"); x.add_argument("-n", type=int, default=20); x.add_argument("--event"); x.add_argument("--json", action="store_true")
    x = sub.add_parser("approve", help="批准高風險動作"); x.add_argument("id"); x.add_argument("--confirm")
    x = sub.add_parser("deny", help="拒絕高風險動作"); x.add_argument("id")
    x = sub.add_parser("unban", help="解除封鎖、斷網或鎖帳號"); x.add_argument("target")
    x = sub.add_parser("request", help="手動提出高風險動作"); x.add_argument("action", choices=config.HIGH_RISK); x.add_argument("target"); x.add_argument("--reason")
    x = sub.add_parser("report-login", help="通用登入掛勾"); x.add_argument("ip"); x.add_argument("user"); x.add_argument("result", choices=["ok", "fail"]); x.add_argument("--service", default="web")
    a = ap.parse_args(argv)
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
            "approve": cmd_approve, "report-login": cmd_hook}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
