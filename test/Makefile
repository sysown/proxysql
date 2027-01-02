#!/bin/make -f


PROXYSQL_PATH := $(shell while [ ! -f ./src/proxysql_global.cpp ]; do cd ..; done; pwd)

include $(PROXYSQL_PATH)/include/makefiles_vars.mk
include $(PROXYSQL_PATH)/include/makefiles_paths.mk


IDIRS :=	-I$(PROXYSQL_IDIR) \
			-I$(JEMALLOC_IDIR) \
			-I$(MARIADB_IDIR) \
			-I$(LIBCONFIG_IDIR) \
			-I$(RE2_IDIR) \
			-I$(SQLITE3_IDIR) \
			-I$(PCRE2_IDIR) \
			-I$(SYS_LOC_IDIR) \
			-I$(CLICKHOUSE_CPP_IDIR) \
			-I$(MICROHTTPD_IDIR) \
			-I$(LIBHTTPSERVER_IDIR) \
			-I$(LIBINJECTION_IDIR) \
			-I$(CURL_IDIR) \
			-I$(EV_IDIR) \
			-I$(JSON_IDIR) \
			-I$(SSL_IDIR)


sqlite_history_convert: sqlite_history_convert.cpp
	g++ -ggdb ../lib/SpookyV2.cpp ../lib/debug.cpp ../deps/sqlite3/sqlite3/sqlite3.o sqlite_history_convert.cpp ../lib/sqlite3db.cpp -o sqlite_history_convert $(IDIRS) -pthread -ldl

# Normal 3.1 and 4.0 builds provide these runtime controls.
# Each probe starts disposable servers. No TAP environment is needed.
MYSQL_PIPELINE_DIR := $(PROXYSQL_PATH)/doc/mysql-backend-pipelining
MYSQL_PIPELINE_BINARY ?= $(PROXYSQL_PATH)/src/proxysql

.PHONY: mysql-pipeline
mysql-pipeline:
	python3 -B $(MYSQL_PIPELINE_DIR)/shadow_probe.py "$(MYSQL_PIPELINE_BINARY)"
	python3 -B $(MYSQL_PIPELINE_DIR)/probe.py
	python3 -B $(MYSQL_PIPELINE_DIR)/policy_probe.py
	python3 -B $(MYSQL_PIPELINE_DIR)/ordinary_warning_probe.py "$(MYSQL_PIPELINE_BINARY)" --experiment
	python3 -B $(MYSQL_PIPELINE_DIR)/direct_result_probe.py "$(MYSQL_PIPELINE_BINARY)"
	python3 -B $(MYSQL_PIPELINE_DIR)/warning_failure_probe.py "$(MYSQL_PIPELINE_BINARY)"
	python3 -B $(MYSQL_PIPELINE_DIR)/pipeline_probe.py "$(MYSQL_PIPELINE_BINARY)"

.PHONY: pgsql-pipeline
pgsql-pipeline:
	python3 -B $(MYSQL_PIPELINE_DIR)/pgsql_shadow_probe.py "$(MYSQL_PIPELINE_BINARY)"
	python3 -B $(MYSQL_PIPELINE_DIR)/pgsql_driver_probe.py "$(MYSQL_PIPELINE_BINARY)"
