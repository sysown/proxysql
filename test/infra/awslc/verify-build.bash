#!/usr/bin/env bash
# Audit the Linux 4.0 executable and the five in-tree plugins after make.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../../.." && pwd)
core="$repo/src/proxysql"
artifacts=(
    "$core"
    "$repo/plugins/mysqlx/ProxySQL_MySQLX_Plugin.so"
    "$repo/plugins/duckdb/ProxySQL_DuckDB_Plugin.so"
    "$repo/plugins/genai/ProxySQL_GenAI_Plugin.so"
    "$repo/plugins/mysql_router/proxysql_mysql_router.so"
    "$repo/plugins/tcp_proxy/proxysql_tcp_proxy.so"
)

for artifact in "${artifacts[@]}"; do
    deps=$(ldd "$artifact")
    if grep -Eq 'lib(crypto|ssl)\.so|not found' <<<"$deps"; then
        printf 'Unexpected dependency in %s\n%s\n' "$artifact" "$deps" >&2
        exit 1
    fi
    provider=$(nm --defined-only "$artifact" | awk '
        $NF == "awslc_version_string" { aws_lc = 1 }
        $NF == "OSSL_PROVIDER_load" || $NF == "EVP_PKEY_CTX_new_from_name" { openssl = 1 }
        END { print (aws_lc ? "aws-lc" : "none") (openssl ? "+openssl" : "") }
    ')
    case $provider in
        aws-lc) [[ $artifact == "$core" ]] ;;
        none) [[ $artifact != "$core" ]] ;;
        *) false ;;
    esac || { printf 'Unexpected TLS symbols in %s\n' "$artifact" >&2; exit 1; }
    printf 'Verified %s\n' "${artifact#"$repo/"}"
done
