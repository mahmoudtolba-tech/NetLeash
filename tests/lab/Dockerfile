# NetLeash FRR lab target (test-only, opt-in, needs SYS_ADMIN; see tests/lab/guard.py).
# FRR zebra + mgmtd + staticd with vtysh as the login shell, plus OpenSSH.
# Base pinned by digest (debian:trixie-slim, 2026-12-18); Debian packages only.
FROM debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends frr openssh-server openssl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /usr/bin/vtysh -G frrvty netops \
 && printf 'service integrated-vtysh-config\n' > /etc/frr/vtysh.conf \
 && printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM no\nPermitRootLogin no\nAllowUsers netops\n' > /etc/ssh/sshd_config.d/lab.conf \
 && ssh-keygen -A \
 && cp /etc/shadow /etc/shadow.base && ln -sf /run/lab/shadow /etc/shadow
COPY frr.conf /etc/frr/frr.conf
COPY entrypoint.sh /entrypoint.sh
# The root filesystem is read-only at run time; /etc/frr is a tmpfs filled from /etc/frr.base.
# No DAC_OVERRIDE at run time: the base copy is root-owned and world-readable (no secrets in it).
RUN cp -a /etc/frr /etc/frr.base && chown -R root:root /etc/frr.base && chmod -R a+rX /etc/frr.base \
 && chmod 755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
