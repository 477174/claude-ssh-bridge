FROM alpine:3.20
RUN apk add --no-cache openssh-server openssh-keygen \
 && adduser -D -s /bin/sh deploy \
 && echo "deploy:$(head -c 32 /dev/urandom | base64)" | chpasswd \
 && mkdir -p /etc/csb /var/lib/csb/nonces /home/deploy/.ssh /shared \
 && chmod 1777 /shared && chmod 700 /home/deploy/.ssh && chown deploy: /home/deploy/.ssh \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers deploy\n' > /etc/ssh/sshd_config.d/csb.conf \
 && printf 'Include /etc/ssh/sshd_config.d/*.conf\n' >> /etc/ssh/sshd_config
COPY src/csb/resources/csb-gate.sh /usr/local/sbin/csb-gate
# e2e: the gate runs as the unprivileged `deploy` user, so key + nonce dir belong to it (production: root). gate.conf/ticket.key are written by entrypoint.sh
RUN chmod 0755 /usr/local/sbin/csb-gate && chown deploy: /var/lib/csb/nonces && chmod 0700 /var/lib/csb/nonces
COPY docker/sshd-target/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
