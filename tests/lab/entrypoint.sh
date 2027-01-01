#!/bin/sh
# Test-only. LAB_PASSWORD is a canary created by the test run; it exists nowhere else.
# The root filesystem is read-only; /run, /var/tmp, /var/lib/frr, /var/log/frr and /etc/frr are tmpfs.
set -eu
mkdir -p /run/lab /run/sshd /run/frr /var/tmp/frr
chmod 0700 /run/lab
# The test writes the canary password into /run/lab/pw over `docker exec -i` (never via -e).
i=0
while [ ! -s /run/lab/pw ] && [ "$i" -lt 120 ]; do sleep 0.5; i=$((i + 1)); done
[ -s /run/lab/pw ] || { echo "no lab password delivered" >&2; exit 1; }
hash=$(openssl passwd -6 -stdin < /run/lab/pw)
rm -f /run/lab/pw
sed "s|^netops:[^:]*:|netops:${hash}:|" /etc/shadow.base > /run/lab/shadow
chown root:shadow /run/lab/shadow && chmod 0640 /run/lab/shadow
cp -a /etc/frr.base/. /etc/frr/
chown -R frr:frr /etc/frr /run/frr /var/lib/frr /var/log/frr /var/tmp/frr
chmod 0755 /etc/frr
/usr/lib/frr/zebra -d -F traditional -u frr -g frr
/usr/lib/frr/mgmtd -d -F traditional -u frr -g frr
/usr/lib/frr/staticd -d -F traditional -u frr -g frr
sleep 1
vtysh -b
exec /usr/sbin/sshd -D -e
