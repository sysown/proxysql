"""Start the disposable local MySQL fixture inside run.sh's network namespace."""
import os
from pathlib import Path
import secrets
import subprocess as sp
import time

import pymysql


def main():
    os.umask(0o077)
    base = Path.cwd()
    password = secrets.token_hex(16)
    Path('pass').write_text(password)
    Path('client.cnf').write_text(f'mysql-user=bench\nmysql-password={password}\n')
    cmd = ['/mysql84/usr/sbin/mysqld', '--no-defaults', '--basedir=/mysql84/usr',
           '--mysql-native-password=ON', f'--datadir={base}/data']
    with open('mysql.log', 'w') as log:
        sp.run(cmd + ['--initialize-insecure'], stdout=log, stderr=log, check=True)
        child = sp.Popen(cmd + ['--bind-address=127.0.0.1', '--port=27480', f'--socket={base}/my.sock',
                               '--mysqlx=OFF', '--max-connections=2500', '--skip-log-bin',
                               '--innodb-buffer-pool-size=64M', '--secure-file-priv=NULL', '--skip-name-resolve'],
                         stdout=log, stderr=log, start_new_session=True)
    for _ in range(150):
        if child.poll() is not None:
            raise RuntimeError('MySQL exited')
        try:
            db = pymysql.connect(unix_socket=str(base/'my.sock'), user='root', autocommit=True)
            break
        except pymysql.MySQLError:
            time.sleep(.1)
    else:
        raise TimeoutError('MySQL startup')
    with db, db.cursor() as c:
        c.execute('CREATE DATABASE bench')
        c.execute("CREATE USER 'bench'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY %s", (password,))
        c.execute("GRANT SELECT ON bench.* TO 'bench'@'127.0.0.1'")
        sp.run(['sysbench', '--mysql-user=root', f'--mysql-socket={base}/my.sock', '--mysql-db=bench',
                '--tables=1', '--table-size=100000', '--rand-seed=42', 'oltp_point_select', 'prepare'], check=True)
        c.execute('SELECT COUNT(*),MIN(id),MAX(id) FROM bench.sbtest1')
        assert c.fetchone() == (100000, 1, 100000)
        c.execute('CHECKSUM TABLE bench.sbtest1')
        print(c.fetchone())


if __name__ == '__main__':
    main()
