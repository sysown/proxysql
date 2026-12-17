OPENSSL_VERSION := 3.5.10

DEPS_PATH ?= $(PROXYSQL_PATH)/deps
TLS_PROVIDER ?= openssl
export TLS_PROVIDER

AWS_LC_BUILD_STAMP := $(DEPS_PATH)/.proxysql-aws-lc
ifeq ($(TLS_PROVIDER),aws-lc)
ifneq ($(PROXYSQL40),1)
$(error TLS_PROVIDER=aws-lc requires PROXYSQL40=1)
endif
ifneq ($(UNAME_S),Linux)
$(error TLS_PROVIDER=aws-lc is supported on Linux only)
endif
SSL_PATH := $(realpath $(AWS_LC_PREFIX))
ifeq ($(SSL_PATH),)
$(error Set AWS_LC_PREFIX to a static AWS-LC installation)
endif
SSL_LDIR := $(SSL_PATH)/lib
ifneq ($(shell grep -c '^\#define OPENSSL_IS_AWSLC$$' "$(SSL_PATH)/include/openssl/base.h" 2>/dev/null),1)
$(error AWS_LC_PREFIX must contain AWS-LC headers)
endif
ifneq ($(words $(wildcard $(SSL_LDIR)/libssl.a $(SSL_LDIR)/libcrypto.a)),2)
$(error AWS_LC_PREFIX must contain lib/libssl.a and lib/libcrypto.a)
endif
ifneq ($(wildcard $(SSL_LDIR)/libssl.so $(SSL_LDIR)/libcrypto.so),)
$(error AWS_LC_PREFIX must be a static-only installation)
endif
ifneq ($(wildcard $(DEPS_PATH)/libssl/openssl/libssl.a),)
$(error Build AWS-LC in a fresh checkout without built OpenSSL archives)
endif
ifneq ($(wildcard $(AWS_LC_BUILD_STAMP)),)
ifneq ($(file <$(AWS_LC_BUILD_STAMP)),$(SSL_PATH))
$(error Use a fresh checkout to change AWS_LC_PREFIX)
endif
endif
else ifeq ($(TLS_PROVIDER),openssl)
ifneq ($(wildcard $(AWS_LC_BUILD_STAMP)),)
$(error Use a fresh checkout to build OpenSSL after building with AWS-LC)
endif
SSL_PATH := $(DEPS_PATH)/libssl/openssl
SSL_LDIR := $(SSL_PATH)
else
$(error Expected TLS_PROVIDER=openssl or TLS_PROVIDER=aws-lc, got '$(TLS_PROVIDER)')
endif
SSL_IDIR := $(SSL_PATH)/include
LIB_SSL_PATH := $(SSL_LDIR)/libssl.a
LIB_CRYPTO_PATH := $(SSL_LDIR)/libcrypto.a
OPENSSL_STATIC_LIBS := $(LIB_SSL_PATH) $(LIB_CRYPTO_PATH)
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
