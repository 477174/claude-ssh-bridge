# Target the OWNER administers: `deploy` logs in with the owner's key and has passwordless sudo (like a real server); csb-gate is NOT preinstalled.
FROM alpine:3.20
RUN apk add --no-cache openssh-server openssh-keygen sudo \
 && adduser -D -s /bin/sh deploy && echo "deploy:$(head -c 32 /dev/urandom | base64)" | chpasswd \
 && echo 'deploy ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/deploy && chmod 0440 /etc/sudoers.d/deploy \
 && mkdir -p /home/deploy/.ssh /shared && chmod 700 /home/deploy/.ssh && chown deploy: /home/deploy/.ssh \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers deploy\n' > /etc/ssh/sshd_config.d/csb.conf \
 && printf 'Include /etc/ssh/sshd_config.d/*.conf\n' >> /etc/ssh/sshd_config
COPY docker/sshd-admin/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
