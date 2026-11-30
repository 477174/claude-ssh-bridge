FROM alpine:3.20
RUN apk add --no-cache openssh-server openssh-keygen \
 && adduser -D -s /bin/sh deploy \
 && echo "deploy:$(head -c 32 /dev/urandom | base64)" | chpasswd \
 && mkdir -p /etc/csb /home/deploy/.ssh /shared \
 && chmod 1777 /shared && chmod 700 /home/deploy/.ssh && chown deploy: /home/deploy/.ssh \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers deploy\n' > /etc/ssh/sshd_config.d/csb.conf \
 && printf 'Include /etc/ssh/sshd_config.d/*.conf\n' >> /etc/ssh/sshd_config
COPY src/csb/resources/csb-gate.sh /usr/local/sbin/csb-gate
RUN chmod 0755 /usr/local/sbin/csb-gate && printf 'mode=open\n' > /etc/csb/gate.conf
COPY docker/sshd-target/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
