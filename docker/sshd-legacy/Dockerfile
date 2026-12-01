# Target of an OLD (gate/vault model) csb install: csb block in root's authorized_keys + csb-gate + /etc/csb gate files + nonce dir.
FROM alpine:3.20
RUN apk add --no-cache openssh-server openssh-keygen \
 && mkdir -p /root/.ssh /shared /etc/csb /var/lib/csb/nonces /usr/local/sbin && chmod 700 /root/.ssh && chmod 1777 /shared \
 && echo "root:$(head -c 32 /dev/urandom | base64)" | chpasswd \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n' > /etc/ssh/sshd_config.d/e2e.conf \
 && printf 'Include /etc/ssh/sshd_config.d/*.conf\n' >> /etc/ssh/sshd_config \
 && printf '#!/bin/sh\nexit 126\n' > /usr/local/sbin/csb-gate && chmod 0755 /usr/local/sbin/csb-gate \
 && printf 'mode=enforce\nalias=web-old\n' > /etc/csb/gate.conf && head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/csb/ticket.key \
 && chmod 0600 /etc/csb/ticket.key
COPY docker/sshd-legacy/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
