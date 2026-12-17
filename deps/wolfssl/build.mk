WOLFSSL_VERSION := 5.9.4-stable
WOLFSSL_ARCHIVE := wolfssl-$(WOLFSSL_VERSION).tar.gz
WOLFSSL_SOURCE := wolfssl/build/wolfssl-$(WOLFSSL_VERSION)
WOLFSSL_FLAGS_FILE := wolfssl/.proxysql-build-flags
OPENSSL_BUILD_STAMP := $(SSL_PATH)/.proxysql-build-complete
WOLFSSL_SP_ASM ?= $(if $(filter x86_64,$(UNAME_M)),1,0)
WOLFSSL_ARCH_FLAGS := $(if $(filter x86_64,$(UNAME_M)),--enable-aesni --enable-intelasm)
ifeq ($(WOLFSSL_SP_ASM),1)
ifneq ($(UNAME_M),x86_64)
$(error WOLFSSL_SP_ASM=1 is supported on x86_64 only)
endif
WOLFSSL_ARCH_FLAGS += --enable-sp --enable-sp-asm
else ifeq ($(WOLFSSL_SP_ASM),0)
WOLFSSL_ARCH_FLAGS += --disable-sp --disable-sp-asm
else
$(error WOLFSSL_SP_ASM must be 0 or 1)
endif
WOLFSSL_OUTPUTS := $(OPENSSL_STATIC_LIBS) $(LIB_SSL_PATH) $(LIB_CRYPTO_PATH) $(SSL_PATH)/include/wolfssl/options.h

WOLFSSL_BUILD_FLAGS := $(CC) $(CXX) $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) \
	$(OPENSSL_SANITIZER_LDFLAGS) $(WOLFSSL_ARCH_FLAGS)
export WOLFSSL_BUILD_FLAGS

.PHONY: force-wolfssl libssl
force-wolfssl:

$(WOLFSSL_FLAGS_FILE): force-wolfssl
	@printf '%s\n' "$$WOLFSSL_BUILD_FLAGS" | cmp -s - "$@" || \
		printf '%s\n' "$$WOLFSSL_BUILD_FLAGS" > "$@"
ifneq ($(filter-out $(wildcard $(WOLFSSL_OUTPUTS)),$(WOLFSSL_OUTPUTS)),)
$(OPENSSL_BUILD_STAMP): force-wolfssl
endif

$(OPENSSL_BUILD_STAMP): wolfssl/$(WOLFSSL_ARCHIVE) wolfssl/$(WOLFSSL_ARCHIVE).sha256 \
		wolfssl/build.mk $(WOLFSSL_FLAGS_FILE)
	cd wolfssl && sha256sum -c $(WOLFSSL_ARCHIVE).sha256
	@touch "$(WOLFSSL_PROVIDER_MARKER)"
	rm -rf wolfssl/build "$(SSL_PATH)"
	mkdir -p wolfssl/build
	tar --no-same-owner -xf wolfssl/$(WOLFSSL_ARCHIVE) -C wolfssl/build
	cd $(WOLFSSL_SOURCE) && ./autogen.sh
	cd $(WOLFSSL_SOURCE) && CC="$(CC)" CXX="$(CXX)" \
		CFLAGS="$(CFLAGS) $(CPPFLAGS) -fPIC -DHAVE_SECRET_CALLBACK $(OPENSSL_SANITIZER_LDFLAGS)" \
		LDFLAGS="$(LDFLAGS) $(OPENSSL_SANITIZER_LDFLAGS)" \
		./configure --prefix="$(SSL_PATH)" --enable-static --disable-shared \
		--enable-opensslall --enable-tls13 --enable-curve25519 --enable-alpn $(WOLFSSL_ARCH_FLAGS) \
		--enable-certgen --enable-keygen --disable-examples --disable-crypttests
	+$(MAKE) -C $(WOLFSSL_SOURCE) install
	# The compatibility probes in upstream dependencies use -lssl and -lcrypto.
	ln -s libwolfssl.a "$(LIB_SSL_PATH)"
	ln -s libwolfssl.a "$(LIB_CRYPTO_PATH)"
	@for output in $(WOLFSSL_OUTPUTS); do test -s "$$output" || exit 1; done
	@touch "$@"

libssl: $(OPENSSL_BUILD_STAMP)
