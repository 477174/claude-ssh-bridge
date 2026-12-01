# Target the OWNER administers as root (key login). csb-gate is NOT preinstalled: `csb setup` installs it (the gate runs as root: it reads the root-only ticket key).
FROM alpine:3.20
RUN apk add --no-cache openssh-server openssh-keygen \
 && mkdir -p /root/.ssh /shared && chmod 700 /root/.ssh && echo "root:$(head -c 32 /dev/urandom | base64)" | chpasswd \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n' > /etc/ssh/sshd_config.d/csb.conf \
 && printf 'Include /etc/ssh/sshd_config.d/*.conf\n' >> /etc/ssh/sshd_config
COPY docker/sshd-admin/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
