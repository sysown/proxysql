#!/bin/make -f

# Walk upward until we find the repo root (src/proxysql_global.cpp).  A hop
# counter stops the climb at / on a sparse checkout that omits the marker
# file -- otherwise we'd loop forever.  Fails fast with a clear message so
# build output doesn't look like it's hanging.
PROXYSQL_PATH := $(shell set -e; d="$$PWD"; for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do if [ -f "$$d/src/proxysql_global.cpp" ]; then echo "$$d"; exit 0; fi; if [ "$$d" = "/" ]; then break; fi; d="$$(dirname "$$d")"; done; echo "ERROR: plugins/duckdb/Makefile: could not find src/proxysql_global.cpp (repo root) from $$PWD; sparse checkout missing include/ and src/proxysql_global.cpp?" >&2; exit 1)

ifneq (,$(findstring ERROR,$(PROXYSQL_PATH)))
$(error $(PROXYSQL_PATH))
endif

# Capture caller flags before this Makefile assigns flags for plugin objects.
# Environment exports survive assignments and otherwise leak plugin flags into
# the dependency submake, invalidating an already prepared artifact identity.
DUCKDB_DEP_CXXFLAGS := $(CXXFLAGS)

include $(PROXYSQL_PATH)/include/makefiles_vars.mk
include $(PROXYSQL_PATH)/include/makefiles_paths.mk

PLUGIN_DIR := $(PROXYSQL_PATH)/plugins/duckdb
ODIR := $(PLUGIN_DIR)/obj
PLUGIN_SO := $(PLUGIN_DIR)/ProxySQL_DuckDB_Plugin.so

# duckdb_session.cpp is the first plugin source to include the full
# MySQL_Session.h / PgSQL_Session.h stack (needed for the templated
# session handler): that chain pulls in cpp.h -> PgSQL_Thread.h ->
# proxysql_admin.h -> ProxySQL_RESTAPI_Server.hpp -> httpserver.hpp,
# plus prometheus's Exposer and libcurl/libev/libdaemon/microhttpd
# headers that Admin's REST API server declares inline. None of the
# earlier plugin sources needed these, so they were not in IDIRS before.
IDIRS := -I$(PROXYSQL_IDIR) -I$(PLUGIN_DIR)/include -I$(SQLITE3_IDIR) \
	-I$(DUCKDB_IDIR) -I$(SSL_IDIR) -I$(PROMETHEUS_IDIR) -I$(LIBCONFIG_IDIR) \
	-I$(JEMALLOC_IDIR) -I$(MARIADB_IDIR) -I$(RE2_IDIR) -I$(ZSTD_IDIR) \
	-I$(POSTGRESQL_IDIR) -I$(LIBUSUAL_IDIR) \
	-I$(LIBHTTPSERVER_IDIR) -I$(MICROHTTPD_IDIR) -I$(CURL_IDIR) \
	-I$(EV_IDIR) -I$(LIBDAEMON_IDIR) -I$(JSON_IDIR) -I$(LIBSCRAM_IDIR) \
	-I$(PARSERSQL_IDIR) \
	-I$(PROXYSQL_PATH)/deps/lz4/lz4/lib

OPTZ ?= -O2 -ggdb
# Propagate feature-tier flags from the top-level build.  These MUST match
# the flags libproxysql.a was built with; a mismatch silently changes the
# ProxySQL_PluginDescriptor / ProxySQL_PluginServices layout the core and
# the plugin each see, and the loader then reads past the end of the
# plugin's static descriptor.
#
# Tier cascade (mirrors the top-level Makefile):
#   PROXYSQL40=1 ⇒ PROXYSQL31=1 ⇒ PROXYSQLFFTO=1 + PROXYSQLTSDB=1 + PROXYSQLED25519=1
ifeq ($(PROXYSQL40),1)
	PROXYSQL31 := 1
endif
ifeq ($(PROXYSQL31),1)
	PROXYSQLFFTO := 1
	PROXYSQLTSDB := 1
	PROXYSQLED25519 := 1
endif

PSQL40 :=
ifeq ($(PROXYSQL40),1)
	PSQL40 := -DPROXYSQL40
endif
PSQL31 :=
ifeq ($(PROXYSQL31),1)
	PSQL31 := -DPROXYSQL31
endif
PSQLFFTO :=
ifeq ($(PROXYSQLFFTO),1)
	PSQLFFTO := -DPROXYSQLFFTO
endif
PSQLTSDB :=
ifeq ($(PROXYSQLTSDB),1)
	PSQLTSDB := -DPROXYSQLTSDB
endif
# The core defines PROXYSQLED25519 when PROXYSQL31 is set (see the top-level
# Makefile). mysql_connection.h and MySQL_Protocol.h add members under that
# macro, so a plugin compiled without it reads core structures such as
# MySQL_Connection::userinfo at shifted offsets.
PSQLED25519 :=
ifeq ($(PROXYSQLED25519),1)
	PSQLED25519 := -DPROXYSQLED25519
endif

# -fvisibility=hidden + -fvisibility-inlines-hidden hides every C++ symbol by
# default; only the explicitly extern "C"-declared
# proxysql_plugin_descriptor_v1 entry point is exported. This prevents ODR
# collisions with the proxysql core when the .so is dlopen'd, and avoids
# leaking template instantiations across the boundary.
CXXFLAGS := $(STDCPP) -fPIC -fvisibility=hidden -fvisibility-inlines-hidden \
	$(OPTZ) $(WGCOV) $(WASAN) -pthread \
	$(PSQLCH) $(PSQL40) $(PSQL31) $(PSQLFFTO) $(PSQLTSDB) $(PSQLED25519)

# Hardening flags. Skip _FORTIFY_SOURCE under ASAN (incompatible) and when
# OPTZ contains -O0 (requires optimisation to take effect).
ifeq ($(WASAN),)
    ifeq (,$(findstring -O0,$(OPTZ)))
        CXXFLAGS += -D_FORTIFY_SOURCE=2
    endif
endif
CXXFLAGS += -fstack-protector-strong

.DEFAULT_GOAL := all

# DuckDB exports its configured static archive set. Bundled jemalloc
# is Linux-specific, so macOS correctly produces fewer archives. Validate the manifest rather than a platform-independent count.
DUCKDB_AR := $(DUCKDB_LDIR)/libduckdb_static.a
DUCKDB_ARCHIVE_LISTER := $(PROXYSQL_PATH)/deps/duckdb/list-static-archives.sh

SRCS := $(PLUGIN_DIR)/src/duckdb_mysql_select_compat.cpp $(PLUGIN_DIR)/src/duckdb_mysql_select_context.cpp $(PLUGIN_DIR)/src/duckdb_mysql_select_metadata.cpp $(PLUGIN_DIR)/src/duckdb_prepared_adapter.cpp $(PLUGIN_DIR)/src/duckdb_prepared_provider.cpp $(PLUGIN_DIR)/src/duckdb_mysql_set.cpp $(PLUGIN_DIR)/src/duckdb_plugin.cpp $(PLUGIN_DIR)/src/duckdb_config.cpp $(PLUGIN_DIR)/src/duckdb_engine.cpp $(PLUGIN_DIR)/src/duckdb_result.cpp $(PLUGIN_DIR)/src/duckdb_admin_schema.cpp $(PLUGIN_DIR)/src/duckdb_session.cpp $(PLUGIN_DIR)/src/duckdb_listener.cpp $(PLUGIN_DIR)/src/duckdb_replica.cpp $(PLUGIN_DIR)/src/duckdb_replica_types.cpp $(PLUGIN_DIR)/src/duckdb_replica_admin.cpp $(PLUGIN_DIR)/src/duckdb_replica_snapshot.cpp $(PLUGIN_DIR)/src/duckdb_replica_values.cpp $(PLUGIN_DIR)/src/duckdb_replica_binlog.cpp
HEADERS := $(wildcard $(PLUGIN_DIR)/include/*.h) $(PROXYSQL_PATH)/include/ProxySQL_Plugin.h
OBJS := $(patsubst $(PLUGIN_DIR)/src/%.cpp,$(ODIR)/%.o,$(SRCS))
DEPS := $(OBJS:.o=.d)

# The plugin's build identity: see plugins/plugin_build_id.mk.
include $(PROXYSQL_PATH)/plugins/plugin_build_id.mk
OBJS += $(PLUGIN_BUILD_ID_OBJ)
DEPFLAGS := -MMD -MP

$(ODIR):
	mkdir -p $(ODIR)

# Reevaluate identity before compiling, including an already present archive.
# Explicit external DUCKDB_PATH overrides remain validated by the archive checker.
ifeq ($(abspath $(DUCKDB_PATH)),$(abspath $(PROXYSQL_PATH)/deps/duckdb/duckdb))
.PHONY: prepare-duckdb
prepare-duckdb:
$(DUCKDB_AR): prepare-duckdb
	CXXFLAGS='$(subst ','"'"',$(DUCKDB_DEP_CXXFLAGS))' $(MAKE) -C $(PROXYSQL_PATH)/deps PROXYSQL40=1 DEPS_MODE=$(or $(DEPS_MODE),auto) duckdb
	@test -f $@ || { echo "ERROR: deps duckdb build did not produce $@" >&2; exit 1; }
else
$(DUCKDB_AR):
	CXXFLAGS='$(subst ','"'"',$(DUCKDB_DEP_CXXFLAGS))' $(MAKE) -C $(PROXYSQL_PATH)/deps PROXYSQL40=1 duckdb
	@test -f $@ || { echo "ERROR: deps duckdb build did not produce $@" >&2; exit 1; }
endif

# Build-flag freshness stamp (root cause C1 fix, part 2). The .o rule below
# previously depended only on sources, headers and $(DUCKDB_AR) -- NOT on
# $(CXXFLAGS) -- so running `make` here with a different OPTZ (in
# particular, with or without -DDEBUG) than the last build silently reused
# stale .o files instead of recompiling. That is exactly how a
# release-flavoured ProxySQL_DuckDB_Plugin.so could end up loaded into a
# core built with `make debug`: MySQL_Protocol.h's `dump_pkt` and
# PgSQL_Session.h's `dbg_extended_query_backend_conn` are DEBUG-only
# fields that shift the byte offsets of every member declared after them
# in MySQL_Data_Stream / PgSQL_Session (MySQL_Data_Stream holds
# MySQL_Protocol BY VALUE), so a plugin built for the wrong DEBUG setting
# corrupts memory instead of failing to build. The loader now also refuses
# such a mismatched plugin at dlopen time (see
# PROXYSQL_PLUGIN_ABI_DEBUG_BIT in include/ProxySQL_Plugin.h) -- this
# stamp is the build-side half: it makes a flag change force a real
# recompile so the mismatch is far less likely to be produced in the
# first place.
BUILDFLAGS_STAMP := $(ODIR)/.buildflags

.PHONY: FORCE
FORCE:

# Rewrite the stamp only when CXXFLAGS actually changed, so its mtime
# doesn't tick (forcing a same-flags rebuild) on every invocation, but
# building with different flags always finally does force one.
$(BUILDFLAGS_STAMP): FORCE | $(ODIR)
	@if [ ! -f $@ ] || [ "$$(cat $@ 2>/dev/null)" != "$(CXXFLAGS)" ]; then \
		echo "$(CXXFLAGS)" > $@; \
	fi

# Recompile ParserSQL consumers when its headers and archive are rebuilt.
$(addprefix $(ODIR)/,duckdb_mysql_set.o duckdb_mysql_select_compat.o): $(PARSERSQL_LDIR)/libsqlparser.a

$(ODIR)/%.o: $(PLUGIN_DIR)/src/%.cpp $(HEADERS) $(DUCKDB_AR) $(BUILDFLAGS_STAMP) | $(ODIR)
	$(CXX) -c -o $@ $< $(CXXFLAGS) $(DEPFLAGS) $(IDIRS)

-include $(DEPS)

# The vendored DuckDB archives were built by DuckDB's own CMake, not by
# this Makefile, so none of their objects carry -fvisibility=hidden -- that
# flag only applies to duckdb_plugin.o/duckdb_config.o/duckdb_engine.o
# above. As long as no plugin code referenced any DuckDB symbol (true
# through Task 3), --start-group never pulled any archive member into the
# .so and this went unnoticed. Task 4 is the first to call duckdb_open_ext
# et al., which pulls in real archive objects and, with their default
# visibility, re-exposes thousands of DuckDB-internal symbols (fmt, hll,
# mbedtls, re2, ...) from the plugin .so -- exactly the ODR-collision risk
# -fvisibility=hidden exists to prevent. This is a per-linker problem, not a
# Linux-only one: static-archive objects retain default visibility on both
# ELF and Mach-O, since the archives were compiled by DuckDB's own CMake
# build with no knowledge of this plugin's CXXFLAGS. Each linker needs its
# own explicit instrument to re-hide them:
#   - GNU ld (Linux): --exclude-libs,ALL treats every symbol pulled from a
#     static archive as local in the output.
#   - Apple's ld64 (macOS): no --exclude-libs equivalent exists.
#     -exported_symbol,_<name> is the ld64 analogue -- it hides everything
#     except the named symbol(s) (Mach-O prepends "_" to C symbol names).
#     Used in the single-flag form (rather than -exported_symbols_list with
#     a file) because only the two extern "C" entry points the loader looks
#     up are meant to be exported: proxysql_plugin_build_id_v1, which it
#     checks first, and proxysql_plugin_descriptor_v1.
# Neither branch changes which archives/objects get linked (unlike
# --whole-archive or hand-listing archives).
#
# Native macOS validation also checks that only these two are exported
# and exercises DuckDB queries after loading the plugin in a PROXYSQL40 core.
PLUGIN_LDFLAGS :=
PLUGIN_SYSTEM_LIBS := -lm -lpthread
ifeq ($(UNAME_S),Darwin)
PLUGIN_LDFLAGS += -Wl,-undefined,dynamic_lookup -Wl,-exported_symbol,_proxysql_plugin_descriptor_v1 \
	-Wl,-exported_symbol,_proxysql_plugin_build_id_v1
else
PLUGIN_LDFLAGS += -Wl,--exclude-libs,ALL
PLUGIN_SYSTEM_LIBS += -ldl
endif

# --start-group/--end-group (not --whole-archive) resolves the circular
# references between the DuckDB archives without pulling every object
# from every archive into the .so -- --whole-archive was tried and works,
# but bloats the .so enormously since it forces in the whole set
# unconditionally instead of just what's referenced.
#
# Apple's ld64 does not understand GNU --start-group/--end-group (and does
# not need it: ld64 resolves archive member references in multiple passes
# by default), so the group flags are Linux-only. macOS CI does build this
# plugin (CI-build-macos-macos-14-genai.yml sets PROXYSQL40=1), so this is
# not a hypothetical.
DUCKDB_LINK_GROUP_START :=
DUCKDB_LINK_GROUP_END :=
ifneq ($(UNAME_S),Darwin)
DUCKDB_LINK_GROUP_START := -Wl,--start-group
DUCKDB_LINK_GROUP_END := -Wl,--end-group
endif

.PHONY: check-duckdb-archives
check-duckdb-archives: $(DUCKDB_AR)
	@sh $(DUCKDB_ARCHIVE_LISTER) $(DUCKDB_PATH)/build/release >/dev/null
	@for loader in $(DUCKDB_STATIC_LOADER_SRCS); do \
		test -s "$$loader" || { echo "ERROR: missing DuckDB static extension loader: $$loader; rebuild deps/duckdb" >&2; exit 1; }; \
	done

$(DUCKDB_STATIC_LOADER_SRCS): $(DUCKDB_AR)
	@test -s $@ || { echo "ERROR: missing DuckDB static extension loader: $@; rebuild deps/duckdb" >&2; exit 1; }

# AWS-LC is exported by the 4.0 executable for all in-process users.
# Retain the existing DuckDB link flags in the standard build.
DUCKDB_TLS_LIBS := $(if $(filter openssl,$(TLS_PROVIDER)),-L$(SSL_LDIR) -lssl -lcrypto)

$(PLUGIN_SO): $(OBJS) $(DUCKDB_AR) $(DUCKDB_ARCHIVE_LISTER) $(DUCKDB_STATIC_LOADER_SRCS) $(MARIADB_LDIR)/libmariadbclient.a Makefile | check-duckdb-archives
	@duckdb_archives=$$(sh $(DUCKDB_ARCHIVE_LISTER) $(DUCKDB_PATH)/build/release) || exit $$?; \
	$(CXX) $(SHARED_FLAGS) -o $@ $(OBJS) $(CXXFLAGS) -I$(DUCKDB_IDIR) -pthread $(DUCKDB_STATIC_LOADER_SRCS) \
		$(DUCKDB_LINK_GROUP_START) $$duckdb_archives $(DUCKDB_LINK_GROUP_END) \
		$(DUCKDB_TLS_LIBS) \
		-L$(MARIADB_LDIR) -lmariadbclient $(PLUGIN_LDFLAGS) $(PLUGIN_SYSTEM_LIBS)

.PHONY: all
all: $(PLUGIN_SO)

.PHONY: clean
clean:
	rm -rf $(ODIR) $(PLUGIN_SO)
