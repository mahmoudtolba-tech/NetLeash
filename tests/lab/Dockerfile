# NetLeash FRR lab target: FRR mgmtd + staticd (vtysh as the login shell) + OpenSSH. Test-only.
# No zebra: no kernel routes, no interface or routing-protocol config (security + architect 12-30).
# Base pinned by digest (debian:trixie-slim, 2026-12-18).
FROM debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends frr openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /usr/bin/vtysh -G frrvty netops \
 && mkdir -p /run/sshd \
 && printf 'service integrated-vtysh-config\n' > /etc/frr/vtysh.conf \
 && printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM no\nPermitRootLogin no\nAllowUsers netops\n' > /etc/ssh/sshd_config.d/lab.conf
COPY frr.conf /etc/frr/frr.conf
COPY entrypoint.sh /entrypoint.sh
# Lab only: /etc/frr 0755 and its files 0644 (no secrets in the lab config), so root inside the
# container needs no DAC_OVERRIDE (security 12-30: try without it first).
RUN chown frr:frr /etc/frr/frr.conf && chmod 755 /etc/frr && chmod 644 /etc/frr/*.conf /etc/frr/daemons \
 && chmod 755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
