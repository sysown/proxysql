#!/bin/bash

# Give every node of a dbdeployer replication sandbox the TLS material of its master.
#
# Each mysqld generates its own CA at initialization, and every one of them has the same
# subject ("MySQL_Server_<version>_Auto_Generated_CA_Certificate") and no key identifiers.
# OpenSSL looks an issuer up by subject, so in a bundle with the CAs of all the nodes only the
# first one is ever used: the certificates of the other nodes fail with "certificate signature
# failure". ProxySQL then repeats failed handshakes until the node blocks its host
# (max_connect_errors, error 1129), which breaks the tests that run later.
share_node_tls() {
    local container=$1 password=$2
    local sandbox node port
    local -a in=(docker exec -e "MYSQL_PWD=${password}" "${container}")

    sandbox=$("${in[@]}" bash -c 'ls -d /root/sandboxes/rsandbox_*') || return
    for node in node1:3307 node2:3308; do
        port=${node#*:}; node=${node%:*}
        echo ">>> Sharing the master's TLS certificates with ${node} (port ${port})"
        "${in[@]}" bash -c "cd '${sandbox}/master/data' && cp -p ca.pem ca-key.pem \
            server-cert.pem server-key.pem client-cert.pem client-key.pem '${sandbox}/${node}/data/'" || return
        case "${sandbox}" in
            */rsandbox_5_7_*) restart_replica_57 "${container}" "${password}" "${sandbox}/${node}" "${port}" || return ;;
            *) "${in[@]}" mysql -h127.0.0.1 -P"${port}" -uroot -e 'ALTER INSTANCE RELOAD TLS' || return ;;
        esac
    done

    # One CA must now verify every node.
    for port in 3306 3307 3308; do
        if ! "${in[@]}" mysql -h127.0.0.1 -P"${port}" -uroot --ssl-mode=VERIFY_CA \
            --ssl-ca="${sandbox}/master/data/ca.pem" -e 'DO 1'; then
            echo "ERROR: the certificate of ${container}:${port} is not signed by the shared CA" >&2
            return 1
        fi
    done
}

# MySQL 5.7 has no ALTER INSTANCE RELOAD TLS: restart the replica, and set again what its
# entrypoint sets only at runtime (read_only, super_read_only).
restart_replica_57() {
    local container=$1 password=$2 node_dir=$3 port=$4 i
    local -a mysql=(docker exec -e "MYSQL_PWD=${password}" "${container}" mysql -h127.0.0.1 -P"${port}" -uroot)

    docker exec "${container}" "${node_dir}/restart" || return
    "${mysql[@]}" -e 'START SLAVE; SET GLOBAL read_only=1; SET GLOBAL super_read_only=1' || return
    for i in $(seq 30); do
        [ "$("${mysql[@]}" -E -e 'SHOW SLAVE STATUS' | grep -cE 'Slave_(IO|SQL)_Running: Yes')" = 2 ] && return 0
        sleep 1
    done
    echo "ERROR: replication did not resume on ${container}:${port}" >&2
    return 1
}
