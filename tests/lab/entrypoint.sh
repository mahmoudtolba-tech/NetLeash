#!/bin/sh
# Test-only. LAB_PASSWORD is a canary created by the test run; it exists nowhere else.
set -eu
[ -n "${LAB_PASSWORD:-}" ] || { echo "LAB_PASSWORD missing" >&2; exit 1; }
echo "netops:${LAB_PASSWORD}" | chpasswd
unset LAB_PASSWORD
ssh-keygen -A >/dev/null
# Without DAC_OVERRIDE, root cannot write into frr-owned 0755 dirs: give them to root:frr 0775
# so watchfrr (root) and the daemons (frr) can both write their pid files and state.
for d in /run/frr /var/lib/frr /var/log/frr /var/tmp/frr; do
  mkdir -p "$d" && chown root:frr "$d" && chmod 0775 "$d"
done
# Only mgmtd + staticd (no zebra/ospfd: they need SYS_ADMIN/NET_RAW, which the lab does not get).
/usr/lib/frr/mgmtd -d -F traditional -u frr -g frr
/usr/lib/frr/staticd -d -F traditional -u frr -g frr
sleep 1
vtysh -b
exec /usr/sbin/sshd -D -e
