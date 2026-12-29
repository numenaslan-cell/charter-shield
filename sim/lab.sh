#!/bin/bash
# 只在拋棄式測試 VM 內使用。建立一個與外界隔離的網路命名空間，全部流量都留在本機。
# 位址使用文件專用網段（RFC 5737）。
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
L=/run/ashield-lab
case "${1:-}" in
up)
  [ "${ASHIELD_LAB:-}" = yes ] || { echo "請確認這是測試 VM，再加 ASHIELD_LAB=yes"; exit 2; }
  mkdir -p $L /srv/ashield-lab/www; chmod 755 /srv/ashield-lab /srv/ashield-lab/www; touch $L/marker
  [ -e /run/netns/ashield-sim ] || ip netns add ashield-sim
  if ! ip link show ash0 >/dev/null 2>&1; then
  ip link add ash0 type veth peer name ash1 netns ashield-sim
  ip addr add 192.0.2.1/24 dev ash0; ip link set ash0 up
  ip -n ashield-sim link set lo up
  ip -n ashield-sim addr add 192.0.2.2/24 dev ash1; ip -n ashield-sim addr add 192.0.2.50/24 dev ash1; ip -n ashield-sim link set ash1 up
  for n in 198.51.100.0/24 203.0.113.0/24; do
    ip route add $n via 192.0.2.2 dev ash0
    ip -n ashield-sim route add local $n dev lo
  done
  fi
  echo ok > /srv/ashield-lab/www/index.html
  mkdir -p /srv/ashield-lab/www/up; chown www-data /srv/ashield-lab/www/up
  touch $L/access.log $L/hook.jsonl
  cat > $L/nginx.conf <<EOF
user www-data; worker_processes 1; pid $L/nginx.pid; error_log $L/nginx.err;
events { worker_connections 512; }
http {
  log_format lab '\$remote_addr - - [\$time_local] "\$request" \$status \$body_bytes_sent "-" "\$http_user_agent" msec=\$msec';
  access_log $L/access.log lab;
  server { listen 192.0.2.1:8080; root /srv/ashield-lab/www; location /app/ { return 200 "ok"; } }
  server { listen 192.0.2.1:8081; root /srv/ashield-lab/www; access_log off; location / { proxy_pass http://127.0.0.1:8082; proxy_set_header X-Real-IP \$remote_addr; } }
}
EOF
  nginx -c $L/nginx.conf
  nohup python3 "$HERE/loginapp.py" > $L/app.out 2>&1 &
  echo $! > $L/app.pid
  for u in labuser1 labuser2 labuser3; do id $u >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin $u; echo "$u:Lab-Only-Pass-1" | chpasswd; done
  cat > $L/sshd.conf <<EOF
ListenAddress 192.0.2.1:2222
PidFile $L/sshd.pid
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM yes
MaxAuthTries 3
PerSourcePenalties no
AllowUsers labuser1 labuser2 labuser3
ForceCommand /bin/true
EOF
  mkdir -p /run/sshd; /usr/sbin/sshd -f $L/sshd.conf
  # 命名空間內的接收端，給「對外連線」與假通道用
  nohup ip netns exec ashield-sim python3 "$HERE/simulate.py" sink > $L/sink.out 2>&1 &
  echo $! > $L/sink.pid
  printf '#!/bin/sh\necho "$LAB_PW"\n' > /srv/ashield-lab/askpass; chmod 755 /srv/ashield-lab/askpass
  ;;
down)
  # 只停止測試服務；測試檔與測試帳號留在拋棄式 VM 內
  for p in nginx sshd app sink; do [ -f $L/$p.pid ] && kill "$(cat $L/$p.pid)" 2>/dev/null || true; done
  ;;
*) echo "usage: ASHIELD_LAB=yes lab.sh up|down"; exit 2;;
esac
