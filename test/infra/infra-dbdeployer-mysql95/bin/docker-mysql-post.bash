#!/bin/bash
set -e
set -o pipefail
[ -f .env ] && . .env
. ../common/shared-node-tls.bash

CONTAINER="${COMPOSE_PROJECT}-dbdeployer1-1"

# Prepare cert bundle directories
BUNDLE_DIR="${INFRA_LOGS_PATH}/${INFRA_ID}/proxysql"
sudo mkdir -p "${BUNDLE_DIR}"
sudo chmod 777 "${BUNDLE_DIR}"

DB_BUNDLE="${BUNDLE_DIR}/dbservers-cert-bundle.pem"
CA_BUNDLE="${BUNDLE_DIR}/caservers-cert-bundle.pem"
sudo rm -f "${DB_BUNDLE}" "${CA_BUNDLE}"

# Verify all 3 MySQL nodes are reachable
for PORT in 3306 3307 3308; do
    echo -n "Verifying MySQL on ${CONTAINER}:${PORT}..."
    MAX_WAIT=60
    COUNT=0
    while ! docker exec "${CONTAINER}" mysql -h127.0.0.1 -P${PORT} -uroot -p"${ROOT_PASSWORD}" -e "SELECT 1" >/dev/null 2>&1; do
        if [ $COUNT -ge $MAX_WAIT ]; then
            echo " TIMEOUT"
            exit 1
        fi
        echo -n "."
        sleep 2
        COUNT=$((COUNT + 2))
    done
    echo " OK"
done

# One CA for all the nodes, so that the bundle collected below verifies each of them
share_node_tls "${CONTAINER}" "${ROOT_PASSWORD}"

# Verify replication is working on nodes 2 and 3
for PORT in 3307 3308; do
    echo -n "Checking replication on port ${PORT}..."
    REPLICA_STATUS=$(docker exec "${CONTAINER}" mysql -h127.0.0.1 -P${PORT} -uroot -p"${ROOT_PASSWORD}" -E -e "SHOW REPLICA STATUS" 2>/dev/null)
    IO_RUNNING=$(echo "${REPLICA_STATUS}" | grep "Replica_IO_Running:" | awk '{print $2}')
    SQL_RUNNING=$(echo "${REPLICA_STATUS}" | grep "Replica_SQL_Running:" | awk '{print $2}')
    if [ "${IO_RUNNING}" = "Yes" ] && [ "${SQL_RUNNING}" = "Yes" ]; then
        echo " OK (IO: Yes, SQL: Yes)"
    else
        echo " WARNING (IO: ${IO_RUNNING}, SQL: ${SQL_RUNNING})"
    fi
done

# Collect the CA cert shared by all the nodes
echo "Collecting CA cert..."
docker exec "${CONTAINER}" bash -c "cat /root/sandboxes/rsandbox_*/master/data/ca.pem" | sudo tee -a "${DB_BUNDLE}" | sudo tee -a "${CA_BUNDLE}" > /dev/null
[ -f "${DB_BUNDLE}" ] && sudo chmod 666 "${DB_BUNDLE}" "${CA_BUNDLE}" || true

echo "docker-mysql-post.bash complete."
