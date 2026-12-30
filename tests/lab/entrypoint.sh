#!/bin/sh
# Test-only. LAB_PASSWORD is a canary created by the test run; it exists nowhere else.
set -eu
[ -n "${LAB_PASSWORD:-}" ] || { echo "LAB_PASSWORD missing" >&2; exit 1; }
echo "netops:${LAB_PASSWORD}" | chpasswd
unset LAB_PASSWORD
ssh-keygen -A >/dev/null
/usr/lib/frr/frrinit.sh start
exec /usr/sbin/sshd -D -e
