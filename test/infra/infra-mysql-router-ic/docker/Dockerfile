FROM proxysql/ci-infra:dbdeployer-mysql84

ARG MYSQL_SHELL_VERSION=8.4.8

# Retry into a file so a reset cannot feed a partial archive to tar.
RUN curl -fsSL --retry 3 --retry-all-errors --connect-timeout 15 --max-time 120 \
      -o /opt/mysql-shell.tar.gz "https://cdn.mysql.com/archives/mysql-shell/mysql-shell-${MYSQL_SHELL_VERSION}-linux-glibc2.17-x86-64bit.tar.gz" \
    && tar -xzf /opt/mysql-shell.tar.gz -C /opt \
    && rm /opt/mysql-shell.tar.gz \
    && ln -s "/opt/mysql-shell-${MYSQL_SHELL_VERSION}-linux-glibc2.17-x86-64bit/bin/mysqlsh" /usr/local/bin/mysqlsh

COPY entrypoint.sh /entrypoint-mysql-router-ic.sh
RUN chmod +x /entrypoint-mysql-router-ic.sh

EXPOSE 3306 3307 3308 3309
ENTRYPOINT ["/entrypoint-mysql-router-ic.sh"]
