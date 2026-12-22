#!/bin/make -f

.DEFAULT_GOAL := default

PROXYSQL_PATH := $(shell while [ ! -f ./src/proxysql_global.cpp ]; do cd ..; done; pwd)

include $(PROXYSQL_PATH)/include/makefiles_vars.mk
include $(PROXYSQL_PATH)/include/proxysql_tier.mk
include $(PROXYSQL_PATH)/include/makefiles_paths.mk


IDIRS :=	-I$(PROXYSQL_IDIR) \
			-I$(JEMALLOC_IDIR) \
			-I$(MARIADB_IDIR) \
			-I$(LIBCONFIG_IDIR) \
			-I$(LIBDAEMON_IDIR) \
			-I$(RE2_IDIR) \
			-I$(PCRE_IDIR) \
			-I$(PCRE2_IDIR) \
			-I$(CLICKHOUSE_CPP_IDIR) \
			-I$(MICROHTTPD_IDIR) \
			-I$(LIBHTTPSERVER_IDIR) \
			-I$(LIBINJECTION_IDIR) \
			-I$(CURL_IDIR) \
			-I$(EV_IDIR) \
			-I$(PROMETHEUS_IDIR) \
			-I$(LIBUSUAL_IDIR) \
			-I$(LIBSCRAM_IDIR) \
			-I$(SQLITE3_IDIR) \
			-I$(POSTGRESQL_IDIR) \
			-I$(JSON_IDIR) \
			-I$(SSL_IDIR) \
			-I$(ZSTD_IDIR) \
			-I$(PARSERSQL_IDIR) \

LDIRS :=	-L$(PROXYSQL_LDIR) \
			-L$(JEMALLOC_LDIR) \
			-L$(MARIADB_LDIR) \
			-L$(LIBCONFIG_LDIR) \
			-L$(LIBDAEMON_LDIR) \
			-L$(RE2_LDIR) \
			-L$(ABSL_LDIR) \
			-L$(PCRE_LDIR) \
			-L$(PCRE2_LDIR) \
			-L$(MICROHTTPD_LDIR) \
			-L$(LIBHTTPSERVER_LDIR) \
			-L$(LIBINJECTION_LDIR) \
			-L$(CURL_LDIR) \
			-L$(EV_LDIR) \
			-L$(PROMETHEUS_LDIR) \
			-L$(POSTGRESQL_LDIR) \
			-L$(LIBUSUAL_LDIR) \
			-L$(LIBSCRAM_LDIR) \
			-L$(SSL_LDIR) \
			-L$(PARSERSQL_LDIR) \

ifeq ($(UNAME_S),Linux)
	LDIRS += -L$(COREDUMPER_LDIR)
endif
ifeq ($(UNAME_S),Darwin)
	IDIRS += -I/usr/local/include -I/opt/homebrew/include
	LDIRS += -L/usr/local/lib -L/opt/homebrew/lib
endif
ifeq ($(UNAME_S),FreeBSD)
	# System packages (e.g. libuuid, gnutls) install under LOCALBASE.
	LOCALBASE ?= /usr/local
	IDIRS += -I$(LOCALBASE)/include
	LDIRS += -L$(LOCALBASE)/lib
endif


### handle clang issue https://bugs.llvm.org/show_bug.cgi?id=16404
CLANGFIX :=
ifeq ($(CXX),clang++)
#    CLANG_VERSION := $(shell clang -dumpversion | tr '.' ' ' | awk '{ printf("%04d.%04d.%04d", $$1, $$2, $$3) }')
#    CLANG_MIN_VER := $(shell echo 14.0 | tr '.' ' ' | awk '{ printf("%04d.%04d.%04d", $$1, $$2, $$3) }')
#ifneq ($(CLANG_MIN_VER),$(firstword $(sort $(CLANG_VERSION) $(CLANG_MIN_VER))))
    CLANGFIX := --rtlib=compiler-rt --unwindlib=libgcc
#endif
endif

PSQLCH :=
ifeq ($(PROXYSQLCLICKHOUSE),1)
	PSQLCH := -DPROXYSQLCLICKHOUSE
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

PSQLED25519 :=
ifeq ($(PROXYSQLED25519),1)
	PSQLED25519 := -DPROXYSQLED25519
endif



MYCXXFLAGS := $(STDCPP)
ifeq ($(CXX),clang++)
ifneq ($(UNAME_S),Darwin)
	MYCXXFLAGS += -fuse-ld=lld
endif
endif
MYCXXFLAGS += $(IDIRS) $(OPTZ) $(DEBUG) $(PSQLCH) $(PSQL40) $(PSQL31) $(PSQLFFTO) $(PSQLTSDB) $(PSQLED25519) -DGITVERSION=\"$(GIT_VERSION)\" $(NOJEM) $(WGCOV) $(WASAN)


STATICMYLIBS := -Wl,-Bstatic \
				-lconfig \
				-lproxysql \
				-ldaemon \
				-lconfig++ \
				$(RE2_STATIC_LIBS) \
				$(PCRE_LIBS) \
				$(PCRE2_LIBS) \
				-lmariadbclient \
				-lhttpserver \
				-lmicrohttpd \
				-linjection \
				-lev \
				-lscram \
				-lusual \
				-lpq \
				-lpgcommon_shlib \
				-lpgport \
				-lsqlparser \

ifneq ($(NOJEMALLOC),1)
	STATICMYLIBS += -ljemalloc
endif
ifeq ($(UNAME_S),Linux)
	STATICMYLIBS += -lcoredumper
endif

CURL_AR := $(CURL_LDIR)/libcurl.a
CURL_FORCE_LOAD_LIBS := $(call force_load_archives,$(CURL_AR))

MYLIBS := $(EXECUTABLE_EXPORT_FLAGS) $(STATICMYLIBS) $(CURL_FORCE_LOAD_LIBS) $(OPENSSL_FORCE_LOAD_LIBS) -Wl,-Bdynamic -lgnutls -lpthread -lm -lz -lrt -lprometheus-cpp-pull -lprometheus-cpp-core -luuid $(EXTRALINK)

ifeq ($(UNAME_S),Darwin)
	MYLIBS := $(EXECUTABLE_EXPORT_FLAGS) $(RE2_STATIC_LIBS) -lmariadbclient $(CURL_FORCE_LOAD_LIBS) $(OPENSSL_FORCE_LOAD_LIBS) -lpthread -lm -lz -liconv -lgnutls -lprometheus-cpp-pull -lprometheus-cpp-core
else
	CURL_DIR := $(DEPS_PATH)/curl/curl
	IDIRS += -L$(CURL_DIR)/include
	LDIRS += -L$(CURL_DIR)/lib/.libs
endif
ifeq ($(UNAME_S),Linux)
	MYLIBS += -ldl
endif
ifeq ($(UNAME_S),FreeBSD)
	MYLIBS += -lexecinfo
endif
ifeq ($(CENTOSVER),6)
	MYLIBS += -lgcrypt
endif
SQLITE_VEC_OBJ := $(DEPS_PATH)/sqlite3/sqlite3/vec.o
LIBPROXYSQLAR := $(PROXYSQL_LDIR)/libproxysql.a
ifeq ($(UNAME_S),Darwin)
ifneq ($(NOJEMALLOC),1)
	LIBPROXYSQLAR += $(JEMALLOC_LDIR)/libjemalloc.a
endif
	LIBPROXYSQLAR += $(MICROHTTPD_LDIR)/libmicrohttpd.a
	LIBPROXYSQLAR += $(LIBHTTPSERVER_LDIR)/libhttpserver.a
	LIBPROXYSQLAR += $(PCRE_LDIR)/libpcrecpp.a
	LIBPROXYSQLAR += $(PCRE_LDIR)/libpcre.a
	LIBPROXYSQLAR += $(PCRE2_LDIR)/libpcre2-8.a
	LIBPROXYSQLAR += $(LIBDAEMON_LDIR)/libdaemon.a
	LIBPROXYSQLAR += $(LIBCONFIG_LDIR)/libconfig++.a
	LIBPROXYSQLAR += $(LIBCONFIG_LDIR)/libconfig.a
	LIBPROXYSQLAR += $(PARSERSQL_LDIR)/libsqlparser.a
	LIBPROXYSQLAR += $(LIBINJECTION_LDIR)/libinjection.a
	LIBPROXYSQLAR += $(EV_LDIR)/libev.a
	LIBPROXYSQLAR += $(LIBSCRAM_LDIR)/libscram.a
	LIBPROXYSQLAR += $(LIBUSUAL_LDIR)/libusual.a
	LIBPROXYSQLAR += $(POSTGRESQL_PATH)/interfaces/libpq/libpq.a
# libpq 19 uses the public encoding symbols from this archive.
	LIBPROXYSQLAR += $(POSTGRESQL_PATH)/common/libpgcommon_shlib.a
	LIBPROXYSQLAR += $(POSTGRESQL_PATH)/port/libpgport.a
endif
LIBPROXYSQLAR += $(ZSTD_LDIR)/libzstd.a
LIBPROXYSQLAR += $(CITYHASH_LDIR)/libcityhash.a
ifeq ($(PROXYSQLCLICKHOUSE),1)
	LIBPROXYSQLAR += $(CLICKHOUSE_CPP_LDIR)/libclickhouse-cpp-lib.a $(LZ4_LDIR)/liblz4.a
endif
ifeq ($(PROXYSQL40),1)
	LIBPROXYSQLAR += $(SQLITE_VEC_OBJ)
endif

ODIR := obj

EXECUTABLE := proxysql

_OBJ := main.o proxysql_global.o SQLite3_Server.o proxy_tls.o
OBJ := $(patsubst %,$(ODIR)/%,$(_OBJ))

HEADERS := ../include/*.h ../include/*.hpp
# Recompile against changes to the selected Connector/C installation,
# even when the tier flag and include path remain the same.
MARIADB_BUILD_INPUTS := $(wildcard $(MARIADB_IDIR)/*.h $(MARIADB_IDIR)/mysql/*.h) \
	$(wildcard $(MARIADB_LDIR)/libmariadbclient.a)

# Same guard as lib/Makefile, for the same reason: the top-level Makefile passes
# these flags as environment variables on the recursive make command line, so a
# targeted `make -C src obj/Foo.o` inherits none of them and links a
# differently-configured object into the binary. main.o is the object behind
# the tier-mismatch link errors documented in CLAUDE.md. Every object depends on
# the stamp, so any flag change forces a full rebuild instead of silently
# mixing layouts.
BUILD_FLAGS_STAMP := $(ODIR)/.build_flags

# Same exclusions/additions as lib/Makefile: -DGITVERSION=... would otherwise
# change on every commit and force a full rebuild; the compiler is included so a
# toolchain switch invalidates the objects. The macro is dropped with $(subst),
# not $(filter-out), so whitespace inside other quoted flags is preserved.
# Exported and referenced as "$$STAMP_FLAGS" so the shell expands it from the
# environment without re-parsing literal quotes or backticks in a flag.
STAMP_FLAGS := $(CC) $(CXX) $(subst -DGITVERSION=\"$(GIT_VERSION)\",,$(MYCXXFLAGS)) $(CXXFLAGS)
export STAMP_FLAGS

# Order-only prerequisite on $(ODIR), so this recipe cannot race the directory
# rule's own `mkdir` under `make -j` (this one is a plain `mkdir`, not `-p`).
$(BUILD_FLAGS_STAMP): FORCE | $(ODIR)
	@printf '%s\n' "$$STAMP_FLAGS" | cmp -s - $@ || printf '%s\n' "$$STAMP_FLAGS" > $@

.PHONY: FORCE
FORCE:

$(ODIR)/%.o: %.cpp $(HEADERS) $(MARIADB_BUILD_INPUTS) $(BUILD_FLAGS_STAMP)
	$(CXX) -c -o $@ $< $(MYCXXFLAGS) $(CXXFLAGS) -Wall

$(EXECUTABLE): $(ODIR) $(OBJ) $(LIBPROXYSQLAR) $(MARIADB_LDIR)/libmariadbclient.a $(CURL_AR) $(LIB_SSL_PATH) $(LIB_CRYPTO_PATH)
ifeq ($(UNAME_S),Darwin)
	$(CXX) -o $@ $(OBJ) $(CLANGFIX) -force_load $(PROXYSQL_LDIR)/libproxysql.a $(filter-out $(PROXYSQL_LDIR)/libproxysql.a,$(LIBPROXYSQLAR)) $(MYCXXFLAGS) $(CXXFLAGS) $(LDIRS) $(LIBS) $(MYLIBS)
else
	$(CXX) -o $@ $(OBJ) $(CLANGFIX) -Wl,--whole-archive $(PROXYSQL_LDIR)/libproxysql.a -Wl,--no-whole-archive $(filter-out $(PROXYSQL_LDIR)/libproxysql.a,$(LIBPROXYSQLAR)) $(MYCXXFLAGS) $(CXXFLAGS) $(LDIRS) $(LIBS) $(MYLIBS)
endif
ifeq ($(UNAME_S),Darwin)
	shasum $(EXECUTABLE) > $(EXECUTABLE).sha1
else
	sha1sum $(EXECUTABLE) > $(EXECUTABLE).sha1
endif

$(ODIR):
	mkdir $(ODIR)

$(LIBPROXYSQLAR):
	cd $(PROXYSQL_LDIR) && ${MAKE}


### main targets

default: $(EXECUTABLE)

clean:
	rm -rf *.pid $(ODIR)/*.o $(ODIR)/*.gcno $(ODIR)/*.gcda *~ core perf.data* heaptrack.proxysql.* $(EXECUTABLE) $(EXECUTABLE).sha1 $(ODIR)
