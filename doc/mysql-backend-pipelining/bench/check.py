"""Verify actual wire forms and mode precedence before the timed runs."""
import subprocess as sp
import sys
import pymysql
from measure import command, configure, proxy, snapshot


def check(root, case, mode, override=None, remove_policy=False):
    with proxy() as (c, pid):
        configure(c, mode, 1000000, override, benchmark=mode == 'benchmark')
        if remove_policy:
            c.execute("""UPDATE mysql_hostgroup_attributes SET hostgroup_settings='{"handle_warnings":1}'
                         WHERE hostgroup_id=0""")
            c.execute('LOAD MYSQL SERVERS TO RUNTIME')
        args = command(case, smoke=True)
        root.execute('TRUNCATE TABLE mysql.general_log')
        root.execute('SET GLOBAL general_log=ON')
        try:
            sp.run(args, stdout=sp.DEVNULL, check=True)
        finally:
            root.execute('SET GLOBAL general_log=OFF')
        root.execute("SELECT command_type,argument FROM mysql.general_log WHERE argument LIKE 'SELECT %'")
        statements = root.fetchall()
        stats, _ = snapshot(c, pid)
        print(case, mode, override, remove_policy, statements[:3], stats)
        if case in ('prepared', 'mix'):
            expected = 28 if case == 'mix' else 2
            assert sum(cmd == 'Execute' for cmd, _ in statements) == expected
            assert stats['Com_frontend_stmt_execute'] == expected
            if mode == 'shadow':
                assert stats['ps_hits'] + stats['ps_misses'] == expected
                assert stats['ready'] == stats['ps_hits'] > 0
                assert stats['eligible'] == stats['ready']
                assert stats['failed'] == 0
        else:
            prefix = b'SELECT c FROM sbtest1 WHERE id='
            assert len(statements) == 2
            assert all(cmd == 'Query' and sql.startswith(prefix) for cmd, sql in statements)
            assert stats['ps_hits'] == stats['ps_misses'] == 0
            assert stats['eligible'] == (2 if mode == 'shadow' and not remove_policy else 0)
        assert stats['reject_sql'] == 0
        if remove_policy:
            assert stats['reject_policy'] == 2
        if mode == 'benchmark':
            # Single-client preflight must not trigger the driver.
            assert stats['evaluated'] == stats['submitted'] == stats['batches'] == 0, stats
        if mode == 'off':
            assert stats['evaluated'] == 0


if __name__ == '__main__':
    with pymysql.connect(unix_socket='/bench/my.sock', user='root', autocommit=True) as db:
        with db.cursor() as root:
            root.execute("SET GLOBAL log_output='TABLE'")
            check(root, 'text', 'off', 'shadow')
            check(root, 'text', 'shadow', 'off')
            check(root, 'text', 'shadow', remove_policy=True)
            for case in ('text', 'prepared', 'mix'):
                check(root, case, 'shadow')
                if sys.argv[1:] == ['benchmark']:
                    check(root, case, 'benchmark')
