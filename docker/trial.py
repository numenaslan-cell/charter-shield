#!/usr/bin/env python3
"""Container trial: monitor mode, replay SSH spray and web probes, show lights and HMAC verification."""
import argparse, json, os, subprocess, sys, time
from datetime import datetime, timezone

ROOT = "/opt/charter-shield"
CONF = "/etc/charter-shield/config.json"

def say(lang, zh, en):
    print(zh if lang == "zh" else en, flush=True)

def run(args):
    return subprocess.run(args, cwd=ROOT, text=True, capture_output=True)

def setup():
    os.makedirs("/etc/charter-shield", mode=0o700, exist_ok=True)
    os.makedirs("/var/lib/charter-shield", mode=0o700, exist_ok=True)
    os.makedirs("/var/log/nginx", exist_ok=True)
    os.makedirs("/run/charter-shield", exist_ok=True)
    cfg = {
        "mode": "monitor",
        "admin_allowlist": ["192.0.2.50"],
        "sources": {
            "ssh": "file",
            "auth_log": "/var/log/auth.log",
            "web_logs": ["/var/log/nginx/access.log"],
            "packet_capture": False,
            "host_monitor": False,
        },
        "jitter": {"enabled": False},
    }
    with open(CONF, "w") as f:
        json.dump(cfg, f)
    os.chmod(CONF, 0o600)
    pin = subprocess.check_output(["sha256sum", ROOT + "/CONSTITUTION.md"], text=True).split()[0]
    with open("/etc/charter-shield/constitution.sha256", "w") as f:
        f.write(pin + "\n")
    open("/var/log/auth.log", "w").close()
    open("/var/log/nginx/access.log", "w").close()

def append(path, line):
    with open(path, "a") as f:
        f.write(line + "\n")

def stamp_syslog():
    return datetime.now().strftime("%b %d %H:%M:%S")

def stamp_web():
    return datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="auto")
    ap.add_argument("--lang", default="zh", choices=["zh", "en"])
    args = ap.parse_args()
    lang = args.lang
    say(lang, "憲盾 Docker 試用：容器內監看模式，不會修改這台主機的防火牆。",
        "Charter Shield Docker trial: monitor mode inside the container. It does not change the host firewall.")
    setup()
    daemon = subprocess.Popen(["python3", "-B", "-c", "from charter_shield.cli import main; main()", "run"], cwd=ROOT,
                              stdout=open("/tmp/daemon.log", "w"), stderr=subprocess.STDOUT)
    for _ in range(40):
        if os.path.exists("/run/charter-shield/ctl.sock"):
            break
        if daemon.poll() is not None:
            break
        time.sleep(0.25)
    if not os.path.exists("/run/charter-shield/ctl.sock"):
        print(open("/tmp/daemon.log").read())
        say(lang, "常駐程式沒有啟動。", "The daemon did not start.")
        return 1

    say(lang, "重播 SSH 密碼噴灑（多個帳號，來源 198.51.100.23）。",
        "Replaying an SSH password spray (several accounts, source 198.51.100.23).")
    for user in ["alice", "bob", "carol", "dave", "erin", "frank"]:
        append("/var/log/auth.log", f"{stamp_syslog()} trial sshd[100]: Failed password for {user} from 198.51.100.23 port 40000 ssh2")
        time.sleep(0.2)

    say(lang, "重播網頁探測（/.env、/.git/config、/phpmyadmin/，來源 198.51.100.24）。",
        "Replaying web probes (/.env, /.git/config, /phpmyadmin/, source 198.51.100.24).")
    for path in ["/.env", "/.git/config", "/phpmyadmin/", "/.env"]:
        append("/var/log/nginx/access.log",
               f'198.51.100.24 - - [{stamp_web()}] "GET {path} HTTP/1.1" 404 12 "-" "trial"')
        time.sleep(0.2)

    say(lang, "連接埠掃描依賴封包擷取，而擷取會忽略 loopback。這個無網路容器只有 loopback，因此不重播連接埠掃描。",
        "Port-scan detection uses packet capture, and capture ignores loopback. This container has no network except loopback, so a port scan is not replayed.")
    time.sleep(4)

    events = run(["python3", "-B", "-c", "from charter_shield.cli import main; main()", "events", "-n", "30"])
    print(events.stdout)
    if events.stderr:
        print(events.stderr)
    for subject in ["198.51.100.23", "198.51.100.24"]:
        lights = run(["python3", "-B", "-c", "from charter_shield.cli import main; main()", "lights", subject])
        print(lights.stdout or lights.stderr)
    status = run(["python3", "-B", "-c", "from charter_shield.cli import main; main()", "status"])
    print(status.stdout)
    verify = run(["python3", "-B", "-c", "from charter_shield.cli import main; main()", "verify-log"])
    print(verify.stdout or verify.stderr)
    daemon.terminate()
    try:
        daemon.wait(timeout=5)
    except subprocess.TimeoutExpired:
        daemon.kill()
    text = (events.stdout or "") + (status.stdout or "")
    detected = ("198.51.100.23" in text) or ("198.51.100.24" in text) or ("spray" in text) or ("probe" in text)
    verified = verify.returncode == 0 and "OK" in (verify.stdout + verify.stderr)
    if detected and verified:
        say(lang, "試用完成：看到偵測紀錄，且 HMAC 紀錄鏈驗證通過。",
            "Trial finished: detections were recorded and the HMAC log chain verified.")
        return 0
    say(lang, "試用未通過：沒有看到預期的偵測，或紀錄鏈驗證失敗。",
        "Trial failed: expected detections were missing, or the log chain did not verify.")
    print(open("/tmp/daemon.log").read())
    return 1

if __name__ == "__main__":
    sys.exit(main())
