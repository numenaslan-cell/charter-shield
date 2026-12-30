"""外部偵測特徵。完整出處、授權與作者見 THIRD_PARTY_NOTICES.md。
這些特徵仍受原授權約束。比對邏輯是改寫成 Python 的版本，不是原規則的逐字翻譯。"""
import re

# 每筆命中都會把對應的出處寫進紀錄（DRL-1.1 要求命中訊息保留作者）。
CREDIT = {
    "td_ua": "ThreatDefence web_artex_user_agent (MIT)",
    "td_path": "ThreatDefence web_artex_placeholder_probe_paths (MIT)",
    "td_jsp": "ThreatDefence file_event_artex_jsp_webshell_names (MIT)",
    "td_rhythm": "ThreatDefence fixed-rhythm-password-spray, adapted (MIT)",
    "td_metro": "ThreatDefence metronomic-request-rate, adapted (MIT)",
    "td_web": "ThreatDefence proc_creation_lnx_web_service_spawns_shell_or_downloader (MIT)",
    "td_frp": "ThreatDefence proc_creation_frp_or_nps_tunnel_client (MIT)",
    "cs_slow": "CrowdSecurity ssh-slow-bf / ssh-time-based-bf, adapted (MIT)",
    "cs_sens": "CrowdSecurity http-sensitive-files approach (MIT); list from SecLists (MIT)",
    "sigma_web": "Sigma 818f7b24 by Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) (DRL-1.1)",
    "sigma_rev": "Sigma 738d9bcf by Florian Roth (Nextron Systems) (DRL-1.1)",
    "sigma_nc": "Sigma 7f734ed0 by @d4ns4n_, Nasreddine Bencherchali (Nextron Systems) (DRL-1.1)",
    "sigma_perl": "Sigma 259df6bc by @d4ns4n_, Nasreddine Bencherchali (Nextron Systems) (DRL-1.1)",
    "sigma_php": "Sigma c6714a24 by @d4ns4n_ (DRL-1.1)",
    "sigma_py": "Sigma 32e62bc7 by @d4ns4n_, Nasreddine Bencherchali (Nextron Systems) (DRL-1.1)",
    "sigma_ngrok": "Sigma 19bf6fdb by Florian Roth (Nextron Systems) (DRL-1.1)",
    "sigma_l2n": "Sigma c4568f5d by Andreas Braathen (mnemonic.io) (DRL-1.1)",
    "falco_web": "Falco 'Web Server Spawned Shell' / 'Suspicious Child Process', The Falco Authors (Apache-2.0, modified)",
    "falco_rev": "Falco 'Reverse Shell from Web Server', The Falco Authors (Apache-2.0, modified)",
    "falco_fd": "Falco 'Redirect STDOUT/STDIN to Network Connection', The Falco Authors (Apache-2.0, modified)",
}

# 來源：ThreatDefence frameworks/artex/sigma/web/web_artex_user_agent.yml
ARTEX_UA = (
    "artex-readonly/",
    "artex-pentest/",
    "artex-audit/",
    "artex-verify/",
    "artex-spawn/",
    "artex-worker/",
    "artex-enrich/",
    "artex-i21861-canary",
    "artex-canary-",
    "artex-agent",
    "artex-judge-",
    "artex-auth-pentest",
    "artex-authorized-pentest",
    "mozilla/5.0 artex",
    "mozilla/5.0 (artex)",
    "artexverify/",
    "artex/1.0",
    "scopeweaver",
    "spa-api-recon",
    "artex-recon",
)
# 來源：ThreatDefence frameworks/artex/sigma/web/web_artex_placeholder_probe_paths.yml
ARTEX_PATHS = ("zzz-nonexistent", "zzz_nonexistent", "notexist-xyz")
# 來源：ThreatDefence frameworks/artex/sigma/file_event/file_event_artex_jsp_webshell_names.yml
ARTEX_FILES = ("cl1217.jsp", "f1219a.jsp", "z1219.jsp")
# 比對方式參考 CrowdSec http-sensitive-files；條目挑自 SecLists Discovery/Web-Content
SENSITIVE_SUFFIXES = (
    ".sql",
    ".sql.gz",
    ".sql.bz2",
    ".bash_history",
    ".mysql_history",
    ".sqlite_history",
    ".htpasswd",
    ".htaccess",
    ".netrc",
    ".npmrc",
    ".gitconfig",
    ".svn/entries",
    ".ssh/id_rsa",
    "id_rsa",
    "id_dsa",
    ".env.bak",
    ".git/config",
    ".git/head",
    "config/database.yml",
    "sftp-config.json",
    "wp-config.php.bak",
    ".wp-config.php.swp",
    "config.php.bak",
    "configuration.php.bak",
    "dump.rdb",
    ".ds_store",
    "web.config.bak",
    ".idea/workspace.xml",
    ".psql_history",
    ".viminfo",
    ".subversion",
    ".rhosts",
    "database.yml",
    ".bak",
    ".old",
    ".swp",
    "phpinfo.php",
    ".gitlab-ci.yml",
)

SHELLS = {"ash", "bash", "csh", "ksh", "sh", "tcsh", "zsh", "dash", "bsh", "pdksh"}   # Falco shell_binaries + Sigma
# 父程序：合併 ThreatDefence、Sigma 818f7b24、Falco web_server_binaries
WEB_PARENTS = {"nginx", "apache", "apache2", "httpd", "httpd-foregroun", "lighttpd", "caddy", "frankenphp", "gunicorn",
               "uwsgi", "passenger", "unicorn", "php-cgi", "php-fpm", "tomcat", "mysqld", "mariadbd", "postgres"}
# node、java 也常被開發者與 CI 使用，只在服務帳號底下才算（ThreatDefence 的做法）
RUNTIME_PARENTS = {"node", "nodejs", "java"}
SERVICE_USERS = {"www-data", "apache", "nginx", "http", "tomcat", "tomcat9", "jetty", "jboss", "wildfly", "node", "nodejs", "nobody", "daemon"}
# 子程序清單在 config/default.json 的 web_spawn.programs，新增部分取自 Falco 與 Sigma 818f7b24

# 來源：Sigma 738d9bcf（去掉 Windows 專用與較寬鬆的 'nc -lvvp '、'xterm -display 1'）
REV_KEYWORDS = (
    "BEGIN {s = \"/inet/tcp/0/",
    "bash -i >& /dev/tcp/",
    "bash -i >& /dev/udp/",
    "sh -i >$ /dev/udp/",
    "sh -i >$ /dev/tcp/",
    "&& while read line 0<&5; do",
    "/bin/bash -c exec 5<>/dev/tcp/",
    "/bin/bash -c exec 5<>/dev/udp/",
    "nc -e /bin/sh ",
    "/bin/sh | nc",
    "rm -f backpipe; mknod /tmp/backpipe p && nc ",
    ";socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));if(connect(S,sockaddr_in($p,inet_aton($i))))",
    ";STDIN->fdopen($c,r);$~->fdopen($c,w);system$_ while<>;",
    "/bin/sh -i <&3 >&3 2>&3",
    "uname -a; w; id; /bin/bash -i",
    ";os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);os.putenv('HISTFILE','/dev/null');",
    ".to_i;exec sprintf(\"/bin/sh -i <&%d >&%d 2>&%d\",f,f,f)",
    ";while(cmd=c.gets);IO.popen(cmd,\"r\"){|io|c.print",
    "socat exec:'bash -li',pty,stderr,setsid,sigint,sane tcp:",
    "rm -f /tmp/p; mknod /tmp/p p &&",
    " | /bin/bash | telnet ",
    ",echo=0,raw tcp-listen:",
)
# 來源：Falco Reverse Shell from Web Server（只在網頁服務底下套用；/proc 讀到的命令列沒有引號）
FALCO_REV = ("/dev/tcp/", "nc -e", "ncat -e", "bash -i", "python -c import socket", "python3 -c import socket",
             "perl -e use socket", "ruby -rsocket")
NC = {"nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "netcat.openbsd", "netcat.traditional"}
# 來源：ThreatDefence proc_creation_frp_or_nps_tunnel_client
FRP_CONF = ("frpc.toml", "frpc.ini", "frpc.yaml", "frpc.yml", "frpc.json")
# 來源：Sigma 19bf6fdb、c4568f5d。原規則看連線目的網域；本工具沒有 DNS 紀錄，改看命令列
NGROK = tuple(f"tunnel.{r}.ngrok.com" for r in ("us", "eu", "ap", "au", "sa", "jp", "in"))
L2N = re.compile(r"\.localto(net\.com|\.net)(?![\w.-])")


def _all(s, *w):
    return all(x in s for x in w)


def web_context(user, parents, web_accounts):
    """parents：由近到遠的祖先程序名稱（Falco 看到上三層）。回傳出處鍵或 None。"""
    for p in parents[:3]:
        p = p.lower()
        if p in WEB_PARENTS or p.startswith(("php-fpm", "tomcat")):
            return "td_web" if p in ("mysqld", "mariadbd", "postgres") else "falco_web"
        if p in RUNTIME_PARENTS and user in SERVICE_USERS:
            return "td_web"
    return "own" if user in web_accounts else None


def reverse_shell(prog, cmd, in_web):
    low = cmd.lower()
    for k in REV_KEYWORDS:
        if k.lower() in low:
            return "sigma_rev"
    if prog in NC and (" -c " in low or " -e " in low) and re.search(r"(?: |/bin/|\$ifs)(?:a|ba|b|c|k|pdk|tc|z)?sh\b", low):
        return "sigma_nc"
    if prog == "perl" and " -e " in low and (_all(low, "fdopen(", "::socket::inet") or _all(low, "socket", "connect", "open", "exec")):
        return "sigma_perl"
    if prog.startswith("php") and _all(low, " -r ", "fsockopen") and "sh" in low:
        return "sigma_php"
    if prog.startswith("python") and _all(low, " -c ", "import", "pty", "socket", "spawn", ".connect"):
        return "sigma_py"
    if in_web:
        flat = low.replace("'", "").replace('"', "")
        if any(k in flat for k in FALCO_REV) or _all(flat, "mkfifo", "/tmp"):
            return "falco_rev"
    return None


def tunnel_args(names, cmd):
    low = cmd.lower()
    if any(k in low for k in FRP_CONF):
        return "命令列帶有 frpc 設定檔", "td_frp"
    if _all(low, "-server=", "-vkey="):
        return "命令列帶有 NPS 連線參數", "td_frp"
    if ("npc" in names or "npc.exe" in names) and any(k in low for k in ("-server=", "-config=", " install")):
        return "NPS 用戶端 npc", "td_frp"
    if any(k in low for k in NGROK):
        return "命令列含 ngrok 通道網域", "sigma_ngrok"
    if L2N.search(low):
        return "命令列含 LocaltoNet 通道網域", "sigma_l2n"
    return None


# 自行撰寫：依 OpenSSH ssh(1) 手冊解析參數
_SSH_ARG = set("BbcDEeFIiJLlmOoPpQRSWw")
_SSH_FWD = {"remoteforward": "R", "localforward": "L", "dynamicforward": "D"}


def ssh_forwards(argv):
    found, i, args, dest = set(), 0, list(argv[1:]), False
    def opt(v):
        k = re.split(r"[= ]", v.strip(), maxsplit=1)[0].lower()
        if k in _SSH_FWD:
            found.add(_SSH_FWD[k])
    while i < len(args):
        a = args[i]; i += 1
        if a == "--":
            break
        if not a.startswith("-") or len(a) < 2:
            if dest:
                break          # 之後是遠端指令
            dest = True
            continue
        for j, ch in enumerate(a[1:], 2):
            if ch in _SSH_ARG:
                val = a[j:]
                if not val and i < len(args):
                    val = args[i]; i += 1
                if ch in "RLD":
                    found.add(ch)
                elif ch == "o":
                    opt(val)
                break
    return found
