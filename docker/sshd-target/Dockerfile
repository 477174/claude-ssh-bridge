# PRISTINE target: stock sshd + one login user. No csb file of any kind ever lands here (the e2e asserts it by hashing the state).
FROM alpine:3.20
RUN apk add --no-cache openssh-server openssh-keygen \
 && adduser -D -s /bin/sh deploy && echo "deploy:$(head -c 32 /dev/urandom | base64)" | chpasswd \
 && mkdir -p /home/deploy/.ssh /shared && chmod 1777 /shared && chmod 700 /home/deploy/.ssh && chown deploy: /home/deploy/.ssh \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers deploy\n' > /etc/ssh/sshd_config.d/e2e.conf \
 && printf 'Include /etc/ssh/sshd_config.d/*.conf\n' >> /etc/ssh/sshd_config
COPY docker/sshd-target/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
