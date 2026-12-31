#!/bin/make -f


PROXYSQL_PATH := $(shell while [ ! -f ./src/proxysql_global.cpp ]; do cd ..; done; pwd)

include $(PROXYSQL_PATH)/test/tap/build_version.mk
include $(PROXYSQL_PATH)/include/makefiles_vars.mk
include $(PROXYSQL_PATH)/test/tap/connector_tier.mk
include $(PROXYSQL_PATH)/include/makefiles_paths.mk


IDIRS :=	-I$(TAP_IDIR) \
			-I$(RE2_IDIR) \
			-I$(PROXYSQL_IDIR) \
			-I$(JEMALLOC_IDIR) \
			-I$(LIBCONFIG_IDIR) \
			-I$(MARIADB_IDIR) \
			-I$(LIBDAEMON_IDIR) \
			-I$(MICROHTTPD_IDIR) \
			-I$(LIBHTTPSERVER_IDIR) \
			-I$(CURL_IDIR) -I$(EV_IDIR)\
			-I$(PROMETHEUS_IDIR) \
			-I$(DOTENV_DYN_IDIR) \
			-I$(SQLITE3_IDIR) \
			-I$(JSON_IDIR) \
			-I$(POSTGRESQL_IDIR)\
			-I$(LIBSCRAM_IDIR) \
			-I$(LIBUSUAL_IDIR) \
			-I$(SSL_IDIR) \
			-I$(PROXYSQL_PATH)/include

LDIRS :=	-L$(TAP_LDIR) \
			-L$(RE2_LDIR) \
			-L$(ABSL_LDIR) \
			-L$(PROXYSQL_LDIR) \
			-L$(JEMALLOC_LDIR) \
			-L$(LIBCONFIG_LDIR) \
			-L$(MARIADB_LDIR) \
			-L$(LIBDAEMON_LDIR) \
			-L$(MICROHTTPD_LDIR) \
			-L$(LIBHTTPSERVER_LDIR) \
			-L$(CURL_LDIR) -L$(EV_LDIR) \
			-L$(PROMETHEUS_LDIR) \
			-L$(DOTENV_DYN_LDIR) \
			-L$(PCRE_LDIR) \
			-L$(PCRE2_LDIR) \
			-L$(LIBINJECTION_LDIR) \
			-L$(POSTGRESQL_LDIR) \
			-L$(LIBSCRAM_LDIR) \
			-L$(LIBUSUAL_LDIR) \
			-L$(SSL_LDIR) \
			-L$(PARSERSQL_LDIR)

ifeq ($(UNAME_S),Linux)
	LDIRS += -L$(COREDUMPER_LDIR)
endif

# Vendored protobuf 3.21.12 -- mirrors the definitions/usage in
# test/tap/tests/unit/Makefile. ProxySQL builds protobuf locally under
# deps/protobuf/ when PROXYSQL40=1 and the committed plugins/mysqlx/proto
# /*.pb.h files require headers (e.g. <google/protobuf/generated_message
# _bases.h>) that only exist in 3.16+. The vendored install path must be
# on IDIRS/LDIRS so every test_mysqlx_e2e_*-t rule below resolves the
# right headers and the link rules below reference the vendored
# libprotobuf.a explicitly via $(PROTOBUF_LIB) (full path) instead of
# `-lprotobuf`. Going through -lprotobuf races the system v3.12 .so
# that the deb-compliant entrypoint apt-installs for PROXYSQL40 builds
# -- `-Bdynamic -lprotobuf` resolves to the system .so first and the
# .pb.o (built against vendored 3.21 headers) fails to link. Same fix
# as test/tap/tests/unit/Makefile.
ifeq ($(PROXYSQL40),1)
PROTOBUF_VERSION := 3.21.12
PROTOBUF_INSTALL_DIR := $(PROXYSQL_PATH)/deps/protobuf/protobuf-$(PROTOBUF_VERSION)/install
PROTOBUF_INCLUDE_DIR := $(PROTOBUF_INSTALL_DIR)/include
PROTOBUF_LDIR := $(PROTOBUF_INSTALL_DIR)/lib
PROTOBUF_LIB := $(PROTOBUF_LDIR)/libprotobuf.a
IDIRS += -I$(PROTOBUF_INCLUDE_DIR)
LDIRS += -L$(PROTOBUF_LDIR)
endif



ODIR := $(PROXYSQL_PATH)/obj

EXECUTABLE := proxysql

OBJ := $(PROXYSQL_PATH)/src/obj/proxysql_global.o $(PROXYSQL_PATH)/src/obj/main.o $(PROXYSQL_PATH)/src/obj/proxy_tls.o

#SOURCES := ../tap/utils.cpp

CURL_STATIC_LIB := $(CURL_LDIR)/libcurl.a
POSTGRESQL_STATIC_LIBS := $(POSTGRESQL_PATH)/interfaces/libpq/libpq.a \
	$(POSTGRESQL_PATH)/common/libpgcommon_shlib.a \
	$(POSTGRESQL_PATH)/port/libpgport.a

ifeq ($(UNAME_S),Darwin)
MYLIBS_DYNAMIC_PART := -lgnutls -lcpp_dotenv
MYLIBS_STATIC_PART := -lconfig -lproxysql -lsqlparser -ldaemon -lconfig++ $(RE2_STATIC_LIBS) $(PCRE_LIBS) $(PCRE2_LIBS) -lmariadbclient -lhttpserver -lmicrohttpd -linjection -lev -lprometheus-cpp-pull -lprometheus-cpp-core
MYLIBS_LAST_PART := -lpthread -lm -lz -lzstd -liconv -ldl $(EXTRALINK)
MYLIBS := -ltap $(MYLIBS_DYNAMIC_PART) $(MYLIBS_STATIC_PART) \
	$(POSTGRESQL_STATIC_LIBS) $(CURL_STATIC_LIB) $(OPENSSL_STATIC_LIBS) \
	$(MYLIBS_LAST_PART)
else
MYLIBS_DYNAMIC_PART := -Wl,--export-dynamic -Wl,-Bdynamic -lgnutls -lcpp_dotenv -luuid
MYLIBS_STATIC_PART := -Wl,-Bstatic -lconfig -lproxysql -lsqlparser -ldaemon -lconfig++ $(RE2_STATIC_LIBS) $(PCRE_LIBS) $(PCRE2_LIBS) -lmariadbclient -lhttpserver -lmicrohttpd -linjection -lev -lprometheus-cpp-pull -lprometheus-cpp-core
MYLIBS_LAST_PART := $(ZSTD_LDIR)/libzstd.a -Wl,-Bdynamic -lpthread -lm -lz -lrt -ldl $(EXTRALINK)
MYLIBS := -Wl,-Bdynamic -ltap $(MYLIBS_DYNAMIC_PART) $(MYLIBS_STATIC_PART) \
	$(POSTGRESQL_STATIC_LIBS) $(CURL_STATIC_LIB) $(OPENSSL_STATIC_LIBS) \
	$(MYLIBS_LAST_PART)
endif

MYLIBSJEMALLOC :=
ifneq ($(NOJEMALLOC),1)
ifeq ($(UNAME_S),Linux)
MYLIBSJEMALLOC := -Wl,-Bstatic -ljemalloc
endif
endif
STATIC_LIBS := $(CITYHASH_LDIR)/libcityhash.a

ALLOW_MULTI_DEF :=
ifneq ($(UNAME_S),Darwin)
	ALLOW_MULTI_DEF := -Wl,--allow-multiple-definition
endif

RESOLV_LIB :=
ifeq ($(UNAME_S),Linux)
	RESOLV_LIB := -lresolv
endif

LIBCOREDUMPERAR :=
ifeq ($(UNAME_S),Linux)
	LIBCOREDUMPERAR := $(COREDUMPER_LDIR)/libcoredumper.a
	STATIC_LIBS += $(LIBCOREDUMPERAR)
endif

ifneq ($(PROXYSQL40),)
ifneq ($(wildcard $(SQLITE3_LDIR)/vec.o),)
	STATIC_LIBS += $(SQLITE3_LDIR)/vec.o
endif
endif

# Keep public class layouts identical to libproxysql.a. PROXYSQL40 and
# PROXYSQLCLICKHOUSE both change ProxySQL_GlobalVariables. PSQLCH comes from
# makefiles_vars.mk and follows the core's default and explicit opt-out.
# Omitting either define can make TAP-owned GloVars smaller than the
# constructor linked from the archive expects.
PSQL40 :=
ifeq ($(PROXYSQL40),1)
	PSQL40 := -DPROXYSQL40
endif

OPT := $(STDCPP) -O2 -ggdb $(PSQLCH) $(PSQL40) $(WGCOV) $(WASAN) -DGITVERSION=\"$(GIT_VERSION)\"
# Compress ELF debug sections in test binaries. Apple clang accepts -gz but
# does not compress DWARF stored in Mach-O objects, so Darwin omits it.
ifneq ($(UNAME_S),Darwin)
OPT += -Wl,--no-as-needed -gz
endif
OPT += -Wl,-rpath,$(TAP_LDIR) -Wl,-rpath,$(POSTGRESQL_PATH)/interfaces/libpq -Wl,-rpath,$(RE2_LDIR)

### main targets

.DEFAULT: default
.PHONY: default debug
default: all

CUSTOMARGS := -I$(TAP_IDIR) -I$(CURL_IDIR) -I$(SQLITE3_IDIR) -I$(PROXYSQL_IDIR) -I$(JSON_IDIR) -I$(RE2_IDIR) -I$(SSL_IDIR)
CUSTOMARGS += -L$(TAP_LDIR) -L$(CURL_LDIR) -L$(RE2_LDIR) -L$(ABSL_LDIR) -L$(SSL_LDIR) -L$(POSTGRESQL_LDIR)
ifeq ($(UNAME_S),Darwin)
CUSTOMARGS += -ltap -lcpp_dotenv $(RE2_STATIC_LIBS) $(POSTGRESQL_STATIC_LIBS) \
	$(CURL_STATIC_LIB) $(OPENSSL_STATIC_LIBS) -lpthread -lz -lzstd -ldl $(LWGCOV)
else
CUSTOMARGS += -Wl,--export-dynamic -Wl,-Bdynamic -ltap -lcpp_dotenv $(RE2_STATIC_LIBS) \
	$(POSTGRESQL_STATIC_LIBS) $(CURL_STATIC_LIB) $(OPENSSL_STATIC_LIBS) \
	$(ZSTD_LDIR)/libzstd.a -lpthread -lz -ldl $(LWGCOV)
endif

.PHONY: all
all: tests

.PHONY: tests_no_infra
tests_no_infra: admin_set_credentials_logging-t listener_conflicts_validation-t
	./admin_set_credentials_logging-t
	./listener_conflicts_validation-t

DEBUG_OPT := $(STDCPP) -O0 -DDEBUG -ggdb $(PSQLCH) $(PSQL40) $(WGCOV) $(WASAN) -DGITVERSION=\"$(GIT_VERSION)\"
ifneq ($(UNAME_S),Darwin)
DEBUG_OPT += -Wl,--no-as-needed -gz
endif
DEBUG_OPT += -Wl,-rpath,$(TAP_LDIR) -Wl,-rpath,$(POSTGRESQL_PATH)/interfaces/libpq -Wl,-rpath,$(RE2_LDIR)
debug: OPT := $(DEBUG_OPT)
debug: tests

test_cacert_load_and_verify_duration-t: private override OPT += -DPROXYSQL_VENDORED_OPENSSL_VERSION=\"$(OPENSSL_VERSION)\"

tests: CUSTOMARGS += $(OPT)
tests: tests-cpp \
	tests-php \
	tests-py \
	tests-sh \
	setparser_test \
	reg_test_3504-change_user_libmariadb_helper \
	reg_test_3504-change_user_libmysql_helper \
	mysql_reconnect_libmariadb-t \
	mysql_reconnect_libmysql-t \
	test_match_eof_conn_cap_libmysql-t \
	test_match_eof_conn_cap_libmariadb-t \
	test_sqlite3_special_queries_libmariadb-t \
	test_sqlite3_special_queries_libmysql-t \
	test_ssl_fast_forward-2_libmariadb-t \
	test_ssl_fast_forward-2_libmysql-t \
	test_ssl_fast_forward-3_libmariadb-t \
	test_ssl_fast_forward-3_libmysql-t \
	setparser_parsersql_test setparser_parsersql_test-t \
	parsersql_digest_test parsersql_digest_test-t \
	setparser_test2 setparser_test2-t \
	setparser_test3 setparser_test3-t \
	set_testing-240.csv \
	test_clickhouse_server_libmysql-t \
	reg_test_stmt_resultset_err_no_rows_libmysql-t \
	prepare_statement_err3024_libmysql-t \
	prepare_statement_err3024_async-t \
	fast_forward_grace_close_libmysql-t \
	mysql-zstd_compression_level_libmysql-t \
	mysql_query_attributes_libmysql-t \
	fast_forward_switch_replication_deprecate_eof_libmysql-t \
	reg_test_mariadb_stmt_store_result_libmysql-t \
	reg_test_mariadb_stmt_store_result_async-t \
	reg_test_4618-change_user_caching_sha2_libmysql-t \
	reg_test_6758_stmt_call_out_params_libmysql-t
tests:
	@echo "Removing empty .gcno files ..."
	find -L . -type f -name '*.gcno' -empty -ls -delete

# Tests that use GNU ld --wrap (unsupported on macOS)
TESTS_FILTER_DARWIN := test_wexecvp_syscall_failures-t
TESTS_CPP_FILTER := $(if $(filter Darwin,$(UNAME_S)),$(TESTS_FILTER_DARWIN),)

ifneq ($(PROXYSQL40),1)
TESTS_CPP := $(filter-out test_mysqlx_% test_aws_iam_% test_duckdb_plugin_load-t test_duckdb_bench-t $(TESTS_CPP_FILTER),$(patsubst %.cpp,%,$(wildcard *-t.cpp)))
else
TESTS_CPP := $(filter-out $(TESTS_CPP_FILTER),$(patsubst %.cpp,%,$(wildcard *-t.cpp)))
endif

tests-cpp: $(TESTS_CPP)
tests-php: $(patsubst %,php-%,$(wildcard *-t.php))
tests-py: $(patsubst %,py-%,$(wildcard *-t.py))
tests-sh: $(patsubst %,sh-%,$(wildcard *-t.sh))
testgalera: galera_1_timeout_count galera_2_timeout_no_count
testaurora: aurora


### test deps targets

#build_test_deps: $(TAP_LDIR)/libtap$(SHLIB_EXT) $(TEST_MARIADB_LDIR)/libmariadbclient.a $(TEST_MYSQL_LDIR)/libmysqlclient.a

$(TAP_LDIR)/libtap$(SHLIB_EXT):
	cd $(TAP_PATH) && CC=${CC} CXX=${CXX} ${MAKE} 

$(TEST_MARIADB_LDIR)/libmariadbclient.a:
	cd $(TEST_DEPS_PATH) && CC=${CC} CXX=${CXX} ${MAKE} mariadb_client

$(TEST_MYSQL_LDIR)/libmysqlclient.a:
	cd $(TEST_DEPS_PATH) && CC=${CC} CXX=${CXX} ${MAKE} mysql_client


### helper targets

set_testing-240.csv: generate_set_session_csv
	./generate_set_session_csv > set_testing-240.csv

php-%:
	cp $(patsubst php-%,%,$@) $(patsubst php-%.php,%,$@)
	chmod +x $(patsubst php-%.php,%,$@)

py-%:
	cp $(patsubst py-%,%,$@) $(patsubst py-%.py,%,$@)
	chmod +x $(patsubst py-%.py,%,$@)

sh-%:
	cp $(patsubst sh-%,%,$@) $(patsubst sh-%.sh,%,$@)
	chmod +x $(patsubst sh-%.sh,%,$@)

 test_com_register_slave_enables_fast_forward-t: binlog_rpl.h
mysql-query_attributes_malformed-t: mysql_variables_snapshot.h
mysql-prepared_query_cache-t reg_test_stmt_inv_param_offset-t \
reg_test_com_change_user_malformed_packet-t reg_test_5930_mysql_client_pipelining-t \
reg_test_5930_mysql_client_no_read_backpressure-t: tap_socket.h

# The lifecycle regression includes the real fixture implementation.
kill_connection2_fixture-t: kill_connection2_fixture-t.cpp kill_connection2-t.cpp

# The embedded acceptance client only needs TAP and the native client library.
# Reuse the unit TAP objects without the broader integration helper dependencies.
unit/obj/tap.o unit/obj/tap_noise_stubs.o:
	$(MAKE) -C unit $(patsubst unit/%,%,$@)

test_embedded_prepared_schema_mysql-t: %: %.cpp unit/obj/tap.o unit/obj/tap_noise_stubs.o $(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a
	$(CXX) -I$(MARIADB_IDIR) -I$(PROXYSQL_PATH)/test/tap/tap -DPROXYSQL_TEST_BINARY='"$(PROXYSQL_PATH)/src/proxysql"' -DDUCKDB_TEST_PLUGIN='"$(PROXYSQL_PATH)/plugins/duckdb/ProxySQL_DuckDB_Plugin.so"' $< unit/obj/tap.o unit/obj/tap_noise_stubs.o -I$(TAP_IDIR) -I$(MARIADB_IDIR) $(STDCPP) -O0 -ggdb $(WGCOV) $(WASAN) \
		$(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a -lz -ldl -lpthread -lm $(LWGCOV) -o $@

# Standalone native DuckDB prepared-statement protocol clients.
test_duckdb_prepared_mysql-t: %: %.cpp prepared_owned_fixture.h unit/obj/tap.o unit/obj/tap_noise_stubs.o $(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a
	$(CXX) -I$(MARIADB_IDIR) -I$(PROXYSQL_PATH)/test/tap/tap -DPROXYSQL_TEST_BINARY='"$(PROXYSQL_PATH)/src/proxysql"' -DDUCKDB_TEST_PLUGIN='"$(PROXYSQL_PATH)/plugins/duckdb/ProxySQL_DuckDB_Plugin.so"' $< unit/obj/tap.o unit/obj/tap_noise_stubs.o -I$(TAP_IDIR) -I$(MARIADB_IDIR) $(STDCPP) -O0 -ggdb $(WGCOV) $(WASAN) $(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a -lz -ldl -lpthread -lm $(LWGCOV) -o $@

test_duckdb_prepared_pgsql-t: %: %.cpp prepared_owned_fixture.h unit/obj/tap.o unit/obj/tap_noise_stubs.o $(POSTGRESQL_STATIC_LIBS) $(LIBSCRAM_LDIR)/libscram.a $(LIBUSUAL_LDIR)/libusual.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a
	$(CXX) -I$(MARIADB_IDIR) -I$(PROXYSQL_PATH)/test/tap/tap -DPROXYSQL_TEST_BINARY='"$(PROXYSQL_PATH)/src/proxysql"' -DDUCKDB_TEST_PLUGIN='"$(PROXYSQL_PATH)/plugins/duckdb/ProxySQL_DuckDB_Plugin.so"' $< unit/obj/tap.o unit/obj/tap_noise_stubs.o -I$(TAP_IDIR) -I$(POSTGRESQL_IDIR) $(STDCPP) -O0 -ggdb $(WGCOV) $(WASAN) $(POSTGRESQL_STATIC_LIBS) $(LIBSCRAM_LDIR)/libscram.a $(LIBUSUAL_LDIR)/libusual.a $(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a -lz -ldl -lpthread -lm $(LWGCOV) -o $@

# Owns an isolated ProxySQL child for real SIGKILL recovery testing.
test_duckdb_replica_recovery-t test_duckdb_replica_bench-t test_duckdb_mysql_types-t: %: %.cpp duckdb_replica_test_utils.h $(TAP_LDIR)/libtap$(SHLIB_EXT) $(POSTGRESQL_STATIC_LIBS)
	$(CXX) $< $(IDIRS) $(LDIRS) $(OPT) \
		-DPROXYSQL_TEST_BINARY='"$(PROXYSQL_PATH)/src/proxysql"' \
		-DDUCKDB_TEST_PLUGIN='"$(PROXYSQL_PATH)/plugins/duckdb/ProxySQL_DuckDB_Plugin.so"' \
		$(MYLIBS) $(STATIC_LIBS) -o $@

ifeq ($(PROXYSQL40),1)
CLUSTER_LEADER_TEST_PLUGIN := $(PROXYSQL_PATH)/test/tap/test_helpers/libproxysql_fake_plugin.so
test_cluster_leader_election-t: $(CLUSTER_LEADER_TEST_PLUGIN)
# Always asked: the plugin carries the build identity of the core (it changes at every
# commit), and only the unit Makefile knows whether the plugin still has the current
# one. It leaves a current plugin alone, so the test is not linked again.
.PHONY: cluster_leader_test_plugin_force
cluster_leader_test_plugin_force:
$(CLUSTER_LEADER_TEST_PLUGIN): cluster_leader_test_plugin_force
	$(MAKE) -C unit $@
endif

%-t: %-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT) $(POSTGRESQL_STATIC_LIBS)
	$(CXX) $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -o $@

galera_1_timeout_count: galera_1_timeout_count.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DTEST_GALERA $< ../../../src/SQLite3_Server.cpp ../../../lib/ProxySQL_Admin.cpp -I$(COREDUMPER_IDIR) $(IDIRS) $(LDIRS) -L$(CLICKHOUSE_CPP_LDIR) -L$(LZ4_LDIR) $(OPT) $(OBJ) $(MYLIBSJEMALLOC) $(MYLIBS) $(STATIC_LIBS) $(CLICKHOUSE_CPP_LDIR)/libclickhouse-cpp-lib.a $(CLICKHOUSE_CPP_PATH)/contrib/zstd/zstd/libzstdstatic.a $(LZ4_LDIR)/liblz4.a -lscram -lusual $(ALLOW_MULTI_DEF) -o $@

galera_2_timeout_no_count: galera_2_timeout_no_count.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DTEST_GALERA $< ../../../src/SQLite3_Server.cpp ../../../lib/ProxySQL_Admin.cpp -I$(COREDUMPER_IDIR) $(IDIRS) $(LDIRS) -L$(CLICKHOUSE_CPP_LDIR) -L$(LZ4_LDIR) $(OPT) $(OBJ) $(MYLIBSJEMALLOC) $(MYLIBS) $(STATIC_LIBS) $(CLICKHOUSE_CPP_LDIR)/libclickhouse-cpp-lib.a $(CLICKHOUSE_CPP_PATH)/contrib/zstd/zstd/libzstdstatic.a $(LZ4_LDIR)/liblz4.a -lscram -lusual $(ALLOW_MULTI_DEF) -o $@

generate_set_session_csv: generate_set_session_csv.cpp
	$(CXX) $< $(OPT) -o $@

aurora: aurora.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DTEST_AURORA $< ../tap/SQLite3_Server.cpp $(IDIRS) $(LDIRS) $(OPT) $(OBJ) $(MYLIBSJEMALLOC) $(MYLIBS) $(STATIC_LIBS) -o $@

test_tokenizer-t: test_tokenizer-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) -o $@

test_mysql_query_digests_stages-t: test_mysql_query_digests_stages-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) -o $@

MYSQLX_BRIDGE_TESTS := test_mysqlx_plugin_load-t test_mysqlx_admin_tables-t

# Build both bridge tests in one unit submake. Separate recursive makes do not
# share a dependency graph and can otherwise rebuild common objects such as
# unit/obj/test_init.o concurrently.
.PHONY: mysqlx-bridge-tests $(MYSQLX_BRIDGE_TESTS)
mysqlx-bridge-tests:
	$(MAKE) -C unit $(MYSQLX_BRIDGE_TESTS)

$(MYSQLX_BRIDGE_TESTS): mysqlx-bridge-tests
	ln -fs unit/$@ $@

# test_mysqlx_listener_smoke-t was retired with the dormant MysqlxWorker
# path in 98aee7db2. Listener-lifecycle coverage now lives in
# mysqlx_thread_unit-t and mysqlx_robustness_unit-t under unit/.

# test_duckdb_plugin_load-t.cpp (like the mysqlx bridge tests above) links
# ProxySQL_PluginManager, which transitively needs symbols (GloVars, MyHGM,
# mysql_thread___* variables, ...) that are normally only pulled into a link
# via --whole-archive. unit/Makefile's own rule for this target already
# builds it that way (via $(WHOLE_LIBPROXYSQL)) and depends on
# duckdb_plugin_build to make sure the plugin .so exists first; this
# top-level directory's generic `%-t: %-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)`
# pattern rule does neither, so without this explicit (higher-precedence)
# rule `make tests` falls through to the generic one and fails to link with
# "undefined reference to `GloVars'" / `MyHGM` / `mysql_thread___ffto_max_
# buffer_size` etc. -- the classic symptom of a static archive linked
# without --whole-archive missing globals nothing else in the link
# references. Mirrors the $(MYSQLX_BRIDGE_TESTS) rule above exactly.
DUCKDB_BRIDGE_TESTS := test_duckdb_plugin_load-t

.PHONY: duckdb-bridge-tests $(DUCKDB_BRIDGE_TESTS)
duckdb-bridge-tests:
	$(MAKE) -C unit $(DUCKDB_BRIDGE_TESTS)

$(DUCKDB_BRIDGE_TESTS): duckdb-bridge-tests
	ln -fs unit/$@ $@

# test_duckdb_bench-t links the DuckDB C API (native baseline) plus the
# existing TAP mysql/libpq clients. The generic %-t recipe cannot find
# duckdb.h or the configured DuckDB static link set. libduckdb_static.a alone
# does not satisfy DuckDB's symbols -- copy the DUCKDB_ARS pattern from
# test/tap/tests/unit/Makefile and plugins/duckdb/Makefile.
DUCKDB_AR := $(DUCKDB_LDIR)/libduckdb_static.a
DUCKDB_ARS = $(shell find $(DUCKDB_PATH)/build/release -name '*.a' 2>/dev/null)
DUCKDB_LINK_GROUP_START :=
DUCKDB_LINK_GROUP_END :=
ifneq ($(UNAME_S),Darwin)
DUCKDB_LINK_GROUP_START := -Wl,--start-group
DUCKDB_LINK_GROUP_END := -Wl,--end-group
endif

$(DUCKDB_AR):
	$(MAKE) -C $(PROXYSQL_PATH)/deps PROXYSQL40=1 duckdb
	@test -f $@ || { echo "ERROR: deps duckdb build did not produce $@" >&2; exit 1; }

$(DUCKDB_STATIC_LOADER_SRCS): $(DUCKDB_AR)
	@test -s $@ || { echo "ERROR: missing DuckDB static extension loader: $@; rebuild deps/duckdb" >&2; exit 1; }

ifeq ($(PROXYSQL40),1)
test_duckdb_bench-t: test_duckdb_bench-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT) $(DUCKDB_AR) $(DUCKDB_STATIC_LOADER_SRCS)
	$(CXX) $< $(IDIRS) -I$(DUCKDB_IDIR) $(LDIRS) $(OPT) \
		$(DUCKDB_STATIC_LOADER_SRCS) $(DUCKDB_LINK_GROUP_START) $(DUCKDB_ARS) $(DUCKDB_LINK_GROUP_END) \
		$(MARIADB_LDIR)/libmariadbclient.a $(CUSTOMARGS) -lm -o $@
else
test_duckdb_bench-t:
	@echo "ERROR: test_duckdb_bench-t is PROXYSQL40-only" >&2; exit 1
endif

sqlite3-t: sqlite3-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
ifneq ($(PROXYSQL40),)
	$(CXX) $< -DEXCLUDE_TRACKING_VARIABLES $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) $(SQLITE3_LDIR)/vec.o -o $@
else
	$(CXX) $< -DEXCLUDE_TRACKING_VARIABLES $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) -o $@
endif

test_gtid_forwarding-t: test_gtid_forwarding-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) -o $@

test_gtid_from_ok-t: test_gtid_from_ok-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) -o $@

test_ignore_min_gtid-t: test_ignore_min_gtid-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) -o $@

test_admin_prometheus_metrics_dump-t: test_admin_prometheus_metrics_dump-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) -o $@

# Keep the IAM observability contract deterministic and independent of an
# external provider while exercising the production admin/process-global
# integrations through the platform-aware unit-test linker configuration.
.PHONY: test_aws_iam_metrics-t
test_aws_iam_metrics-t:
	$(MAKE) -C unit PROXYSQL40=$(PROXYSQL40) test_aws_iam_metrics-t
	ln -fs unit/test_aws_iam_metrics-t $@

# Build the controlled server first, then use the component-test linker so the
# production MySQL_Connection path can run without a daemon or external provider.
.PHONY: test_aws_iam_backend_auth-t
test_aws_iam_backend_auth-t:
	$(MAKE) -C $(PROXYSQL_PATH)/test/deps/aws_iam_mysql_server PROXYSQL40=$(PROXYSQL40)
	$(MAKE) -C unit PROXYSQL40=$(PROXYSQL40) test_aws_iam_backend_auth-t
	ln -fs unit/test_aws_iam_backend_auth-t $@

create_connection_annotation: test_connection_annotation-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DTEST_AURORA $< $(IDIRS) $(LDIRS) $(OPT) $(OBJ) $(MYLIBS) $(STATIC_LIBS) -o $@

setparser_test: setparser_test.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT) $(PROXYSQL_LDIR)/MySQL_Set_Stmt_Parser.cpp $(LIBPROXYSQLAR) $(LIBCOREDUMPERAR)
ifneq ($(PROXYSQL40),)
	$(CXX) $< -DEXCLUDE_TRACKING_VARIABLES $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) $(SQLITE3_LDIR)/vec.o -o $@
else
	$(CXX) $< -DEXCLUDE_TRACKING_VARIABLES $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) -o $@
endif

setparser_test2-t: setparser_test2
	ln -fs setparser_test2 setparser_test2-t

setparser_test2: setparser_test2.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT) $(PROXYSQL_LDIR)/MySQL_Set_Stmt_Parser.cpp setparser_test_common.h $(LIBPROXYSQLAR) $(LIBCOREDUMPERAR)
ifneq ($(PROXYSQL40),)
	$(CXX) $<  -DEXCLUDE_TRACKING_VARIABLES $(PROXYSQL_LDIR)/MySQL_Set_Stmt_Parser.cpp $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) $(SQLITE3_LDIR)/vec.o -o $@
else
	$(CXX) $<  -DEXCLUDE_TRACKING_VARIABLES $(PROXYSQL_LDIR)/MySQL_Set_Stmt_Parser.cpp $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) -o $@
endif

setparser_test3-t: setparser_test3
	ln -fs setparser_test3 setparser_test3-t

setparser_test3: setparser_test3.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT) $(PROXYSQL_LDIR)/MySQL_Set_Stmt_Parser.cpp setparser_test_common.h $(LIBPROXYSQLAR) $(LIBCOREDUMPERAR)
ifneq ($(PROXYSQL40),)
	$(CXX) $< -DEXCLUDE_TRACKING_VARIABLES -DPARSERDEBUG $(PROXYSQL_LDIR)/MySQL_Set_Stmt_Parser.cpp $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) $(SQLITE3_LDIR)/vec.o -o $@
else
	$(CXX) $< -DEXCLUDE_TRACKING_VARIABLES -DPARSERDEBUG $(PROXYSQL_LDIR)/MySQL_Set_Stmt_Parser.cpp $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) -o $@
endif

reg_test_3504-change_user_libmariadb_helper: reg_test_3504-change_user_helper.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DDISABLE_WARNING_COUNT_LOGGING $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -o $@

reg_test_3504-change_user_libmysql_helper: reg_test_3504-change_user_helper.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
ifneq ($(UNAME_S),Darwin)
	$(CXX) -DLIBMYSQL_HELPER -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL_IDIR) -I$(TEST_MYSQL_EDIR) -L$(TEST_MYSQL_LDIR) -Wl,-Bstatic -lmysqlclient -ltap_mysql57 $(CUSTOMARGS) -o $@
else
	$(CXX) -DLIBMYSQL_HELPER -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL_IDIR) -I$(TEST_MYSQL_EDIR) -L$(TEST_MYSQL_LDIR) -lmysqlclient -ltap_mysql57 $(CUSTOMARGS) -o $@
endif

mysql_reconnect_libmariadb-t: mysql_reconnect.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DDISABLE_WARNING_COUNT_LOGGING $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -o $@

mysql_reconnect_libmysql-t: mysql_reconnect.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

reg_test_4618-change_user_caching_sha2_libmysql-t: reg_test_4618-change_user_caching_sha2.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

mysql_query_attributes_libmysql-t: mysql_query_attributes.cpp mysql_variables_snapshot.h $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

mysql-zstd_compression_level_libmysql-t: mysql-zstd_compression_level-t.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

fast_forward_grace_close_libmysql-t: fast_forward_grace_close.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

test_match_eof_conn_cap_libmysql-t: test_match_eof_conn_cap.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

reg_test_6758_stmt_call_out_params_libmysql-t: reg_test_6758_stmt_call_out_params-t.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

test_match_eof_conn_cap_libmariadb-t: test_match_eof_conn_cap.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DDISABLE_WARNING_COUNT_LOGGING $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -o $@

test_sqlite3_special_queries_libmariadb-t: test_sqlite3_special_queries.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DDISABLE_WARNING_COUNT_LOGGING $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -o $@

test_sqlite3_special_queries_libmysql-t: test_sqlite3_special_queries.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

test_ssl_fast_forward-2_libmariadb-t: test_ssl_fast_forward-2.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DDISABLE_WARNING_COUNT_LOGGING $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -o $@

test_ssl_fast_forward-2_libmysql-t: test_ssl_fast_forward-2.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

test_ssl_fast_forward-3_libmariadb-t: test_ssl_fast_forward-3.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DDISABLE_WARNING_COUNT_LOGGING $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -o $@

test_ssl_fast_forward-3_libmysql-t: test_ssl_fast_forward-3.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

fast_forward_switch_replication_deprecate_eof_libmysql-t: fast_forward_switch_replication_deprecate_eof.cpp $(TAP_LDIR)/libtap_mysql8.a
	$(CXX) -DLIBMYSQL_HELPER8 -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL8_IDIR) -I$(TEST_MYSQL8_EDIR) -L$(TEST_MYSQL8_LDIR) -lmysqlclient -ltap_mysql8 $(RESOLV_LIB) $(CUSTOMARGS) -o $@

test_clickhouse_server_libmysql-t: test_clickhouse_server-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DLIBMYSQL_HELPER -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL_IDIR) -I$(TEST_MYSQL_EDIR) -L$(TEST_MYSQL_LDIR) -lmysqlclient -ltap_mysql57 $(CUSTOMARGS) -o $@

reg_test_stmt_resultset_err_no_rows_libmysql-t: reg_test_stmt_resultset_err_no_rows-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DLIBMYSQL_HELPER -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL_IDIR) -I$(TEST_MYSQL_EDIR) -L$(TEST_MYSQL_LDIR) -lmysqlclient -ltap_mysql57 $(CUSTOMARGS) -o $@

reg_test_mariadb_stmt_store_result_libmysql-t: reg_test_mariadb_stmt_store_result-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DLIBMYSQL_HELPER -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL_IDIR) -I$(TEST_MYSQL_EDIR) -L$(TEST_MYSQL_LDIR) -lmysqlclient -ltap_mysql57 $(CUSTOMARGS) -o $@

reg_test_mariadb_stmt_store_result_async-t: reg_test_mariadb_stmt_store_result-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DASYNC_API $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -o $@

prepare_statement_err3024_libmysql-t: prepare_statement_err3024-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DLIBMYSQL_HELPER -DDISABLE_WARNING_COUNT_LOGGING $< -I$(TEST_MYSQL_IDIR) -I$(TEST_MYSQL_EDIR) -L$(TEST_MYSQL_LDIR) -lmysqlclient -ltap_mysql57 $(CUSTOMARGS) -o $@

prepare_statement_err3024_async-t: prepare_statement_err3024-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) -DASYNC_API $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -o $@

ifneq ($(UNAME_S),Darwin)
test_wexecvp_syscall_failures-t: test_wexecvp_syscall_failures-t.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) -Wl,--wrap=pipe,--wrap=fcntl,--wrap=read,--wrap=poll,--wrap=fork,--wrap=_Znwm,--wrap=opendir $(STATIC_LIBS) -o $@
endif

# Every test that links pg_lite_client.cpp shares one link line. pg_lite_client
# implements PostgreSQL MD5 and SCRAM-SHA-256 client authentication (including the
# stepwise saslBegin/saslFinish pair the mid-handshake reload test drives), so it
# needs -lscram/-lusual; $(ALLOW_MULTI_DEF) resolves the duplicate symbols between
# libscram/libusual and the other vendored static libs (test binaries only, and
# it is empty on Darwin where the linker has no such flag).
PG_LITE_CLIENT_TESTS := \
	pgsql-extended_query_protocol_test-t \
	pgsql-extended_query_flush-t \
	pgsql-reg_test_5273_bind_parameter_format-t \
	pgsql-reg_test_5899_bind_zero_param_formats-t \
	pgsql-reg_test_5300_threshold_resultset_deadlock-t \
	pgsql-reg_test_5866_result_format-t \
	pgsql-reg_test_6138_mixed_result_formats-t \
	pgsql-reg_test_6982_application_name-t \
	pgsql-auth_method_matrix-t \
	pgsql-datatype_matrix-t \
	pgsql-server_side_cursors-t \
	pgsql-scram_reload_midhandshake-t \
	pgsql-scram_user_removed_midhandshake-t \
	pgsql-scram_rotate_midhandshake_backend-t \
	pgsql-native_differential-t \
	pgsql-native_extq-t \
	pgsql-native_pool-t \
	pgsql-extq_local_error_in_txn-t \
	pgsql-extq_implicit_prepare_refused-t \
	pgsql-extq_rule_error_stops_batch-t \
	pgsql-discard_all_txn_block-t \
	pgsql-set_reset_differential-t \
	pgsql-local_error_txn_state-t \
	pgsql-reg_test_6521_cancel_idle_session_busy_poll-t \
	pgsql-reg_test_6345_admin_extended_query_sync-t \
	pgsql-reg_test_6349_auth_anti_enumeration-t \
	test_ffto_pgsql_pipeline-t \
	test_ffto_pgsql_stmt_portal-t

$(PG_LITE_CLIENT_TESTS): %: %.cpp pg_lite_client.cpp pg_lite_client.h $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< pg_lite_client.cpp $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -lscram -lusual $(ALLOW_MULTI_DEF) -o $@

# pgsql_mock_backend.cpp is a scriptable fake PostgreSQL server. It exists to
# reach backend behaviour a real PostgreSQL never produces -- a server that
# vanishes mid-result, or replies in an invalid sequence. These rules differ from
# the generic %-t rule ONLY by compiling pgsql_mock_backend.cpp in alongside the
# test; the generic rule builds $< alone, so the harness would not be linked.
# Nothing else is needed: -lpthread for its listener/worker threads already comes
# from MYLIBS, and unlike the pg_lite_client rules above there is no -lscram or
# -lusual to create duplicate symbols, so $(ALLOW_MULTI_DEF) does not apply.
PGSQL_MOCK_BACKEND_TESTS := \
	pgsql-reg_test_6389_monitor_lifecycle-t \
	pgsql-reg_test_6109_midresult_disconnect-t \
	pgsql-reg_test_6110_invalid_reply_sequence-t \
	pgsql-backend_death_query_retry-t \
	pgsql-reg_test_6375_offline_retry-t \
	pgsql-native_notify-t \
	pgsql-idle_ping_dead_conns-t \
	pgsql-init_connect_mock-t

$(PGSQL_MOCK_BACKEND_TESTS): %: %.cpp pgsql_mock_backend.cpp pgsql_mock_backend.h $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< pgsql_mock_backend.cpp $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -o $@

# Tests that drive the mock backend with raw extended-query messages need both.
PG_LITE_CLIENT_MOCK_BACKEND_TESTS := \
	pgsql-native_mock_backend-t

$(PG_LITE_CLIENT_MOCK_BACKEND_TESTS): %: %.cpp pg_lite_client.cpp pg_lite_client.h pgsql_mock_backend.cpp pgsql_mock_backend.h $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< pg_lite_client.cpp pgsql_mock_backend.cpp $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(STATIC_LIBS) -lscram -lusual $(ALLOW_MULTI_DEF) -o $@

MYSQLX_PROTO_DIR := $(PROXYSQL_PATH)/plugins/mysqlx/proto
MYSQLX_PROTO_SRCS := $(wildcard $(MYSQLX_PROTO_DIR)/*.pb.cc)
MYSQLX_PROTO_OBJS := $(patsubst $(MYSQLX_PROTO_DIR)/%.pb.cc,$(ODIR)/mysqlx_proto_%.pb.o,$(MYSQLX_PROTO_SRCS))

$(ODIR):
	@mkdir -p $(ODIR)

# PROTOBUF_INCLUDE_DIR comes through $(IDIRS) -- added above under the
# ifeq ($(PROXYSQL40),1) block. PROTOBUF_LIB as a prerequisite chains
# the deps protobuf build for anyone running this target standalone.
$(ODIR)/mysqlx_proto_%.pb.o: $(MYSQLX_PROTO_DIR)/%.pb.cc $(PROTOBUF_LIB) | $(ODIR)
	$(CXX) -c -o $@ $< $(STDCPP) -O2 -ggdb \
		-I$(MYSQLX_PROTO_DIR) $(IDIRS) -w

test_mysqlx_e2e_handshake-t: test_mysqlx_e2e_handshake-t.cpp $(PROXYSQL_PATH)/plugins/mysqlx/src/mysqlx_protocol.cpp $(MYSQLX_PROTO_OBJS) $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< $(PROXYSQL_PATH)/plugins/mysqlx/src/mysqlx_protocol.cpp $(MYSQLX_PROTO_OBJS) \
		-I$(PROXYSQL_PATH)/plugins/mysqlx/include -I$(MYSQLX_PROTO_DIR) \
		$(IDIRS) $(LDIRS) $(OPT) $(PROTOBUF_LIB) -ltap -lcpp_dotenv -lmariadbclient \
		$(POSTGRESQL_STATIC_LIBS) $(CURL_STATIC_LIB) $(OPENSSL_STATIC_LIBS) \
		-lpthread -lz -ldl -o $@

test_mysqlx_e2e_routing-t: test_mysqlx_e2e_routing-t.cpp $(PROXYSQL_PATH)/plugins/mysqlx/src/mysqlx_protocol.cpp $(MYSQLX_PROTO_OBJS) $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< $(PROXYSQL_PATH)/plugins/mysqlx/src/mysqlx_protocol.cpp $(MYSQLX_PROTO_OBJS) \
		-I$(PROXYSQL_PATH)/plugins/mysqlx/include -I$(MYSQLX_PROTO_DIR) \
		$(IDIRS) $(LDIRS) $(OPT) $(PROTOBUF_LIB) -ltap -lcpp_dotenv -lmariadbclient \
		$(POSTGRESQL_STATIC_LIBS) $(CURL_STATIC_LIB) $(OPENSSL_STATIC_LIBS) \
		-lpthread -lz -ldl -o $@

# Behavioural validation TAP test for issue #5678 part (b): the X-Protocol
# clients are driven directly via the protocol helpers (same set used by
# test_mysqlx_e2e_*-t), and the admin DELETE+LOAD is issued through
# libmariadbclient (classic protocol on port 6032). Same link-line as the
# e2e routing test.
test_mysqlx_route_drop_inflight-t: test_mysqlx_route_drop_inflight-t.cpp $(PROXYSQL_PATH)/plugins/mysqlx/src/mysqlx_protocol.cpp $(MYSQLX_PROTO_OBJS) $(TAP_LDIR)/libtap$(SHLIB_EXT)
	$(CXX) $< $(PROXYSQL_PATH)/plugins/mysqlx/src/mysqlx_protocol.cpp $(MYSQLX_PROTO_OBJS) \
		-I$(PROXYSQL_PATH)/plugins/mysqlx/include -I$(MYSQLX_PROTO_DIR) \
		$(IDIRS) $(LDIRS) $(OPT) $(PROTOBUF_LIB) -ltap -lcpp_dotenv -lmariadbclient \
		$(POSTGRESQL_STATIC_LIBS) $(CURL_STATIC_LIB) $(OPENSSL_STATIC_LIBS) \
		-lpthread -lz -ldl -o $@

# The historical inflight stub binary was deleted in the same PR that
# removed skip_all() from the framework. The stub had never been more
# than a skip_all() guard pointing operators at the real implementation,
# which lives in test/scripts/mysqlx/behavioral_validation.py
# --scenario shutdown. Once skip_all was removed, the stub had no
# purpose other than to BAIL_OUT on invocation, so the source and this
# Makefile target were removed together. The python scenario is the
# canonical shutdown-inflight test.


### clean targets

.SILENT: clean
.PHONY: clean
clean:
	rm -f *-t || true
	rm -f galera_1_timeout_count galera_2_timeout_no_count aurora || true
	rm -f generate_set_session_csv set_testing-240.csv || true
	rm -f setparser_test setparser_test2 setparser_test3 setparser_parsersql_test parsersql_digest_test || true
	rm -f reg_test_3504-change_user_libmariadb_helper reg_test_3504-change_user_libmysql_helper || true

setparser_parsersql_test-t: setparser_parsersql_test
	ln -fs setparser_parsersql_test setparser_parsersql_test-t

setparser_parsersql_test: setparser_parsersql_test.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT) setparser_test_common.h $(LIBPROXYSQLAR) $(LIBCOREDUMPERAR) $(PARSERSQL_LDIR)/libsqlparser.a
ifeq ($(PROXYSQL40),1)
	$(CXX) $< -DEXCLUDE_TRACKING_VARIABLES $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) $(SQLITE3_LDIR)/vec.o $(PARSERSQL_LDIR)/libsqlparser.a -o $@
else
	$(CXX) $< -DEXCLUDE_TRACKING_VARIABLES $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) $(PARSERSQL_LDIR)/libsqlparser.a -o $@
endif

parsersql_digest_test: private PARSERSQL_DIGEST_TIER_FLAGS := $(if $(filter 1,$(PROXYSQL31) $(PROXYSQL40)),-DPROXYSQL31)
parsersql_digest_test: parsersql_digest_test.cpp $(TAP_LDIR)/libtap$(SHLIB_EXT) $(LIBPROXYSQLAR) $(LIBCOREDUMPERAR) $(PARSERSQL_LDIR)/libsqlparser.a
ifeq ($(PROXYSQL40),1)
	$(CXX) $< $(PARSERSQL_DIGEST_TIER_FLAGS) -DEXCLUDE_TRACKING_VARIABLES $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) $(SQLITE3_LDIR)/vec.o $(PARSERSQL_LDIR)/libsqlparser.a -o $@
else
	$(CXX) $< $(PARSERSQL_DIGEST_TIER_FLAGS) -DEXCLUDE_TRACKING_VARIABLES $(IDIRS) $(LDIRS) $(OPT) $(MYLIBS) $(LIBCOREDUMPERAR) $(PARSERSQL_LDIR)/libsqlparser.a -o $@
endif

parsersql_digest_test-t: parsersql_digest_test
	ln -fs parsersql_digest_test parsersql_digest_test-t

# These tests query the target server capability or active backend mode.
pgsql-server_side_cursors-t pgsql-extended_query_flush-t pgsql-set_parameter_validation_test-t: pgsql_native_tier.h
pgsql-set_reset_differential-t: pgsql_native_tier.h
pgsql-reg_test_6982_application_name-t: pgsql_native_tier.h
pgsql-reg_test_6852_native_bytes_recv-t reg_test_6856_connerr_counted_once-t pgsql-verifier_auth-t: pgsql_native_tier.h
pgsql-reg_test_6793_client_cert_verify-t: frontend_x509_test_utils.h
pgsql-reg_test_6805_large_parameter_description-t pgsql-backend_protocol_tier-t pgsql-discard_all_txn_block-t pgsql-local_error_txn_state-t pgsql-unix_socket-t pgsql-backend_death_query_retry-t pgsql-listen_notify_contract-t pgsql-reg_test_6375_offline_retry-t pgsql-extended_query_protocol_test-t pgsql-unsupported_feature_test-t pgsql-idle_ping_dead_conns-t pgsql-stale_connect_deadline-t: pgsql_native_tier.h

# The native-protocol tests share their transport loop and phase helpers.
pgsql-native_differential-t pgsql-native_extq-t pgsql-native_mock_backend-t pgsql-native_pool-t pgsql-native_notify-t: pgsql-native_transport.h
pgsql-native_differential-t: pgsql-native_tracking.h
pgsql-native_extq-t pgsql-native_mock_backend-t: pgsql_native_tier.h
pgsql-direct_tls_unix_socket-t pgsql-native_differential-t pgsql-native_extq-t pgsql-native_mock_backend-t pgsql-native_pool-t pgsql-startup_protocol_negotiation-t pgsql-tls_negotiation-t pgsql-verifier_auth-t: pgsql_raw_client.h

test_duckdb_prepared_pgsql_extended-t: test_duckdb_prepared_pgsql_extended-t.cpp pg_lite_client.cpp pg_lite_client.h unit/obj/tap.o unit/obj/tap_noise_stubs.o $(POSTGRESQL_STATIC_LIBS) $(LIBSCRAM_LDIR)/libscram.a $(LIBUSUAL_LDIR)/libusual.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a
	$(CXX) -I$(MARIADB_IDIR) -I$(PROXYSQL_PATH)/test/tap/tap -DPROXYSQL_TEST_BINARY='"$(PROXYSQL_PATH)/src/proxysql"' -DDUCKDB_TEST_PLUGIN='"$(PROXYSQL_PATH)/plugins/duckdb/ProxySQL_DuckDB_Plugin.so"' $< pg_lite_client.cpp unit/obj/tap.o unit/obj/tap_noise_stubs.o -I$(TAP_IDIR) -I$(POSTGRESQL_IDIR) -I$(LIBSCRAM_IDIR) -I$(LIBUSUAL_IDIR) -I$(SSL_IDIR) $(STDCPP) -O0 -ggdb $(WGCOV) $(WASAN) $(POSTGRESQL_STATIC_LIBS) $(LIBSCRAM_LDIR)/libscram.a $(LIBUSUAL_LDIR)/libusual.a $(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a -lz -ldl -lpthread -lm $(LWGCOV) -o $@

# Owned analytical mode acceptance through direct and ordinary routed listeners.
test_duckdb_mysql_analytical-t: test_duckdb_mysql_analytical-t.cpp prepared_owned_fixture.h duckdb_replica_test_utils.h unit/obj/tap.o unit/obj/tap_noise_stubs.o $(TAP_IDIR)/pgsql_utils.cpp $(TAP_IDIR)/pgsql_utils.h $(POSTGRESQL_STATIC_LIBS) $(MARIADB_LDIR)/libmariadbclient.a $(LIBSCRAM_LDIR)/libscram.a $(LIBUSUAL_LDIR)/libusual.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a
	$(CXX) -I$(MARIADB_IDIR) -I$(PROXYSQL_PATH)/test/tap/tap -DPROXYSQL_TEST_BINARY='"$(PROXYSQL_PATH)/src/proxysql"' -DDUCKDB_TEST_PLUGIN='"$(PROXYSQL_PATH)/plugins/duckdb/ProxySQL_DuckDB_Plugin.so"' $< $(TAP_IDIR)/pgsql_utils.cpp unit/obj/tap.o unit/obj/tap_noise_stubs.o \
		-I$(TAP_IDIR) -I$(POSTGRESQL_IDIR) $(STDCPP) -O0 -ggdb $(WGCOV) $(WASAN) \
		$(POSTGRESQL_STATIC_LIBS) $(LIBSCRAM_LDIR)/libscram.a $(LIBUSUAL_LDIR)/libusual.a $(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a -lz -ldl -lpthread -lm $(LWGCOV) -o $@

# Prepared acceptance clients use the same owned child and tier-4 plugin.
test_duckdb_prepared_mysql-t test_duckdb_prepared_pgsql-t test_duckdb_prepared_pgsql_extended-t test_embedded_prepared_schema_mysql-t: prepared_owned_fixture.h duckdb_replica_test_utils.h

# CI tier 4 acceptance tests launch their own plugin-enabled ProxySQL.
ifeq ($(PROXYSQL40),1)
.PHONY: prepared-duckdb-plugin
prepared-duckdb-plugin:
	$(MAKE) -C unit duckdb_plugin_build
test_duckdb_mysql_analytical-t test_duckdb_prepared_mysql-t test_duckdb_prepared_pgsql-t test_duckdb_prepared_pgsql_extended-t test_embedded_prepared_schema_mysql-t: | prepared-duckdb-plugin
endif

test_duckdb_prepared_pgsql-t test_duckdb_prepared_pgsql_extended-t: $(MARIADB_LDIR)/libmariadbclient.a

test_embedded_prepared_admin_pgsql-t: test_embedded_prepared_admin_pgsql-t.cpp pg_lite_client.cpp pg_lite_client.h prepared_owned_fixture.h duckdb_replica_test_utils.h unit/obj/tap.o unit/obj/tap_noise_stubs.o $(POSTGRESQL_STATIC_LIBS) $(LIBSCRAM_LDIR)/libscram.a $(LIBUSUAL_LDIR)/libusual.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a
	$(CXX) -I$(MARIADB_IDIR) -I$(PROXYSQL_PATH)/test/tap/tap -DPROXYSQL_TEST_BINARY='"$(PROXYSQL_PATH)/src/proxysql"' -DDUCKDB_TEST_PLUGIN='"$(PROXYSQL_PATH)/plugins/duckdb/ProxySQL_DuckDB_Plugin.so"' $< pg_lite_client.cpp unit/obj/tap.o unit/obj/tap_noise_stubs.o \
		-I$(TAP_IDIR) -I$(POSTGRESQL_IDIR) -I$(LIBSCRAM_IDIR) -I$(LIBUSUAL_IDIR) -I$(SSL_IDIR) $(STDCPP) -O0 -ggdb $(WGCOV) $(WASAN) \
		$(POSTGRESQL_STATIC_LIBS) $(LIBSCRAM_LDIR)/libscram.a $(LIBUSUAL_LDIR)/libusual.a \
		$(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a -lz -ldl -lpthread -lm $(LWGCOV) -o $@

test_embedded_prepared_admin_mysql-t: %: %.cpp prepared_owned_fixture.h duckdb_replica_test_utils.h unit/obj/tap.o unit/obj/tap_noise_stubs.o $(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a
	$(CXX) -I$(MARIADB_IDIR) -I$(PROXYSQL_PATH)/test/tap/tap -DPROXYSQL_TEST_BINARY='"$(PROXYSQL_PATH)/src/proxysql"' -DDUCKDB_TEST_PLUGIN='"$(PROXYSQL_PATH)/plugins/duckdb/ProxySQL_DuckDB_Plugin.so"' $< unit/obj/tap.o unit/obj/tap_noise_stubs.o -I$(TAP_IDIR) -I$(MARIADB_IDIR) $(STDCPP) -O0 -ggdb $(WGCOV) $(WASAN) \
		$(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a -lz -ldl -lpthread -lm $(LWGCOV) -o $@

test_embedded_prepared_admin_cluster-t: test_embedded_prepared_admin_cluster-t.cpp prepared_owned_fixture.h duckdb_replica_test_utils.h unit/obj/tap.o unit/obj/tap_noise_stubs.o $(POSTGRESQL_STATIC_LIBS) $(LIBSCRAM_LDIR)/libscram.a $(LIBUSUAL_LDIR)/libusual.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a
	$(CXX) -I$(MARIADB_IDIR) -I$(PROXYSQL_PATH)/test/tap/tap -DPROXYSQL_TEST_BINARY='"$(PROXYSQL_PATH)/src/proxysql"' -DDUCKDB_TEST_PLUGIN='"$(PROXYSQL_PATH)/plugins/duckdb/ProxySQL_DuckDB_Plugin.so"' $< unit/obj/tap.o unit/obj/tap_noise_stubs.o \
		-I$(TAP_IDIR) -I$(POSTGRESQL_IDIR) -I$(LIBSCRAM_IDIR) -I$(LIBUSUAL_IDIR) -I$(SSL_IDIR) $(STDCPP) -O0 -ggdb $(WGCOV) $(WASAN) \
		$(POSTGRESQL_STATIC_LIBS) $(LIBSCRAM_LDIR)/libscram.a $(LIBUSUAL_LDIR)/libusual.a \
		$(MARIADB_LDIR)/libmariadbclient.a $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a -lz -ldl -lpthread -lm $(LWGCOV) -o $@
