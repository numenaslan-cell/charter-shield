#!/bin/bash
# v0.3 測試環境，接在 lab.sh up 之後。只在拋棄式測試 VM 內使用。
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
L=/run/ashield-lab; S=/srv/ashield-lab
[ "${ASHIELD_LAB:-}" = yes ] || exit 2
case "${1:-}" in
up)
  printf '#!/bin/sh\necho "$PAM_RHOST $PAM_USER" >> %s/pamcount\n' $L > $S/pamcount; chmod 755 $S/pamcount; : > $L/pamcount
  C="auth optional pam_exec.so quiet $S/pamcount"
  sed "s#@include common-auth#$C\n@include common-auth#" /etc/pam.d/sshd > /etc/pam.d/ashield-base
  awk -v c="$C" -v f="$HERE/../deploy/pam-sshd.snippet" '$0=="@include common-auth"{while((getline l < f)>0){if(l~/^#/)continue; if(l~/pam_unix/)print c; print l}; next}{print}' /etc/pam.d/sshd > /etc/pam.d/ashield-pam
  for i in $(seq 10 29); do id lab$i >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin lab$i; echo "lab$i:Lab-Only-Pass-1" | chpasswd; done
  id labshell >/dev/null 2>&1 || useradd -M -s /bin/bash labshell; echo "labshell:Lab-Only-Pass-1" | chpasswd
  for pair in base:2223 pam:2224; do n=${pair%:*}; p=${pair#*:}
    sed -e "s/:2222/:$p/" -e "s#sshd.pid#sshd-$n.pid#" -e '/AllowUsers/d' $L/sshd.conf > $L/sshd-$n.conf
    printf 'PAMServiceName ashield-%s\nMaxStartups 100\nMatch User labshell\n  ForceCommand sleep 300\n' $n >> $L/sshd-$n.conf
    [ -f $L/sshd-extra.conf ] && cat $L/sshd-extra.conf >> $L/sshd-$n.conf
    /usr/sbin/sshd -f $L/sshd-$n.conf
  done
  for m in open closed; do
    sed "s#/etc/nginx/snippets/shield-trap.conf#$HERE/../deploy/shield-trap.conf#" "$HERE/../deploy/nginx-shield-fail$m.conf" > $L/shield-$m.conf
  done
  cat > $L/nginx3.conf <<EOF
user www-data; worker_processes 1; pid $L/nginx3.pid; error_log $L/nginx3.err;
events { worker_connections 512; }
http {
  log_format lab '\$remote_addr - - [\$time_local] "\$request" \$status \$body_bytes_sent "-" "\$http_user_agent" msec=\$msec';
  access_log $L/access.log lab;
  # 僅供測試：用原始網址模擬「已驗證」
  map \$request_uri \$shield_authed { "~authed=1" "1"; default ""; }
  map \$host \$shield_mfa { default ""; }
  server { listen 192.0.2.1:8090; include $L/shield-open.conf;
    location / { auth_request /_shield_auth; proxy_pass http://192.0.2.1:8080/app/; }
    location /admin/ { auth_request /_shield_admin; proxy_pass http://192.0.2.1:8080/app/; } }
  server { listen 192.0.2.1:8092; access_log off; location / { proxy_pass http://127.0.0.1:8083; proxy_set_header X-Real-IP \$remote_addr; } }
  server { listen 192.0.2.1:8091; include $L/shield-closed.conf;
    location / { auth_request /_shield_auth; proxy_pass http://192.0.2.1:8080/app/; } }
}
EOF
  nginx -c $L/nginx3.conf
  [ -f $S/c2.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout $S/c2.key -out $S/c2.pem -days 2 -subj /CN=lab 2>/dev/null
  nohup ip netns exec ashield-sim openssl s_server -quiet -accept 443 -cert $S/c2.pem -key $S/c2.key -www > $L/c2.out 2>&1 &
  echo $! > $L/c2.pid
  ;;
down)
  for p in nginx3 sshd-base sshd-pam c2; do [ -f $L/$p.pid ] && kill "$(cat $L/$p.pid)" 2>/dev/null || true; done
  ;;
esac
