OPENSSL_VERSION := 3.5.10

DEPS_PATH ?= $(PROXYSQL_PATH)/deps
TLS_PROVIDER ?= openssl
export TLS_PROVIDER

AWS_LC_PROVIDER_MARKER := $(DEPS_PATH)/.proxysql-aws-lc
WOLFSSL_PROVIDER_MARKER := $(DEPS_PATH)/.proxysql-wolfssl
ifeq ($(TLS_PROVIDER),aws-lc)
ifneq ($(PROXYSQL40),1)
$(error TLS_PROVIDER=aws-lc requires PROXYSQL40=1)
endif
ifneq ($(UNAME_S),Linux)
$(error TLS_PROVIDER=aws-lc is supported on Linux only)
endif
SSL_PATH := $(DEPS_PATH)/aws-lc/install
SSL_LDIR := $(SSL_PATH)/lib
ifneq ($(wildcard $(DEPS_PATH)/libssl/openssl/libssl.a $(WOLFSSL_PROVIDER_MARKER)),)
$(error Build AWS-LC in a fresh checkout without another TLS provider)
endif
else ifeq ($(TLS_PROVIDER),wolfssl)
ifneq ($(PROXYSQL40),1)
$(error TLS_PROVIDER=wolfssl requires PROXYSQL40=1)
endif
ifneq ($(UNAME_S),Linux)
$(error TLS_PROVIDER=wolfssl is supported on Linux only)
endif
ifneq ($(wildcard $(DEPS_PATH)/libssl/openssl/libssl.a $(AWS_LC_PROVIDER_MARKER)),)
$(error Build wolfSSL in a fresh checkout without another TLS provider)
endif
SSL_PATH := $(DEPS_PATH)/wolfssl/install
SSL_LDIR := $(SSL_PATH)/lib
WOLFSSL_CPPFLAGS := -DPROXYSQL_WOLFSSL -I$(SSL_PATH)/include -include wolfssl/options.h
else ifeq ($(TLS_PROVIDER),openssl)
ifneq ($(wildcard $(AWS_LC_PROVIDER_MARKER) $(WOLFSSL_PROVIDER_MARKER)),)
$(error Use a fresh checkout to build OpenSSL after building with an alternative provider)
endif
SSL_PATH := $(DEPS_PATH)/libssl/openssl
SSL_LDIR := $(SSL_PATH)
else
$(error Expected TLS_PROVIDER=openssl, TLS_PROVIDER=aws-lc or TLS_PROVIDER=wolfssl, got '$(TLS_PROVIDER)')
endif
ifeq ($(TLS_PROVIDER),wolfssl)
SSL_IDIR := $(SSL_PATH)/include/wolfssl
TLS_BUILD_HEADERS := $(SSL_IDIR)/options.h
# Load the wolfSSL headers before source files can bring std::byte into scope.
TLS_INCLUDE_FLAGS := -I$(SSL_IDIR) $(WOLFSSL_CPPFLAGS) -include wolfssl/openssl/x509v3.h
else
SSL_IDIR := $(SSL_PATH)/include
TLS_INCLUDE_FLAGS := -I$(SSL_IDIR)
endif
LIB_SSL_PATH := $(SSL_LDIR)/libssl.a
LIB_CRYPTO_PATH := $(SSL_LDIR)/libcrypto.a
ifeq ($(TLS_PROVIDER),wolfssl)
OPENSSL_STATIC_LIBS := $(SSL_LDIR)/libwolfssl.a
else
OPENSSL_STATIC_LIBS := $(LIB_SSL_PATH) $(LIB_CRYPTO_PATH)
endif
# Configure probes and helper executables that consume instrumented static
# OpenSSL need its sanitizer runtime, even when their own sources are ordinary.
OPENSSL_SANITIZER_LDFLAGS := $(if $(filter 1,$(WITHTSAN)),-fsanitize=thread)

ifeq ($(UNAME_S),Darwin)
EXECUTABLE_EXPORT_FLAGS := -Wl,-export_dynamic
force_load_archives = $(foreach archive,$(1),-Wl,-force_load,$(archive))
else
EXECUTABLE_EXPORT_FLAGS := -Wl,--export-dynamic
force_load_archives = -Wl,--whole-archive $(1) -Wl,--no-whole-archive
endif

OPENSSL_FORCE_LOAD_LIBS := $(call force_load_archives,$(OPENSSL_STATIC_LIBS))
