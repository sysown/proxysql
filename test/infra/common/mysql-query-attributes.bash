#!/bin/bash

install_mysql_query_attributes() {
    local container=$1 host=$2 port=$3 password=$4
    local -a mysql=(docker exec -e "MYSQL_PWD=${password}" "${container}" mysql
        -h"${host}" -P"${port}" -uroot --batch --skip-column-names)
    local probe="SELECT mysql_query_attribute_string('infra_probe') IS NULL"
    if "${mysql[@]}" -e "${probe}" >/dev/null 2>&1; then
        return 0
    fi

    local super_read_only status=0
    super_read_only=$("${mysql[@]}" -e 'SELECT @@GLOBAL.super_read_only') || return
    if [ "${super_read_only}" = 1 ]; then
        "${mysql[@]}" -e 'SET GLOBAL super_read_only=OFF' || return
    fi

    # Provision each node locally and keep the component change out of replication and binlog tests.
    echo ">>> Installing MySQL query_attributes on ${container}:${port}"
    "${mysql[@]}" -e "SET SESSION sql_log_bin=OFF; INSTALL COMPONENT 'file://component_query_attributes'" || status=$?
    if [ "${super_read_only}" = 1 ]; then
        "${mysql[@]}" -e 'SET GLOBAL super_read_only=ON' || return
    fi
    [ "${status}" = 0 ] || return "${status}"
    "${mysql[@]}" -e "${probe}" >/dev/null
}

ensure_mysql_query_attributes() {
    local infra=$1 project=$2 password port node
    case "${infra}" in
        infra-dbdeployer-mysql84*|infra-dbdeployer-mysql90*|infra-dbdeployer-mysql93*|infra-dbdeployer-mysql95*)
            password=$(printf '%s' "${INFRA_ID}" | sha256sum | head -c 10)
            for port in 3306 3307 3308; do
                install_mysql_query_attributes "${project}-dbdeployer1-1" 127.0.0.1 "${port}" "${password}" || return
            done
            ;;
        infra-mysql84)
            password=$(printf '%s' "${INFRA_ID}" | sha256sum | head -c 10)
            for node in mysql1 mysql2 mysql3; do
                install_mysql_query_attributes "${project}-${node}-1" 127.0.0.1 3306 "${password}" || return
            done
            ;;
        infra-mysql-router-ic)
            password=${ROOT_PASSWORD:-$(printf '%s' "${INFRA_ID}" | sha256sum | head -c 10)}
            for port in 3306 3307 3308 3309; do
                install_mysql_query_attributes "${project}-dbdeployer1-1" "dbdeployer1.${infra}" "${port}" "${password}" || return
            done
            ;;
    esac
}
