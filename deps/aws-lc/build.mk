AWS_LC_VERSION := 5.18.0
AWS_LC_ARCHIVE := aws-lc-$(AWS_LC_VERSION).tar.xz
AWS_LC_SOURCE := aws-lc/build/aws-lc-$(AWS_LC_VERSION)
AWS_LC_CMAKE_DIR := aws-lc/build/cmake
AWS_LC_FLAGS_FILE := aws-lc/.proxysql-build-flags
OPENSSL_BUILD_STAMP := $(SSL_PATH)/.proxysql-build-complete

AWS_LC_CMAKE_FLAGS := -DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
	-DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX=$(SSL_PATH) \
	-DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF -DDISABLE_GO=ON \
	-DBUILD_AWSLC_PROVIDER=OFF
AWS_LC_BUILD_FLAGS := $(CC) $(CXX) $(CFLAGS) $(CXXFLAGS) $(CPPFLAGS) $(LDFLAGS) \
	$(OPENSSL_SANITIZER_LDFLAGS) $(AWS_LC_CMAKE_FLAGS)
export AWS_LC_BUILD_FLAGS

.PHONY: force-aws-lc-flags
force-aws-lc-flags:

$(AWS_LC_FLAGS_FILE): force-aws-lc-flags
	@printf '%s\n' "$$AWS_LC_BUILD_FLAGS" | cmp -s - "$@" || \
		printf '%s\n' "$$AWS_LC_BUILD_FLAGS" > "$@"

# A missing install output invalidates the stamp even when the sources and
# compiler settings have not changed.
AWS_LC_OUTPUTS := $(OPENSSL_STATIC_LIBS) $(addprefix $(SSL_IDIR)/openssl/,base.h ssl.h opensslv.h)
ifneq ($(filter-out $(wildcard $(AWS_LC_OUTPUTS)),$(AWS_LC_OUTPUTS)),)
$(OPENSSL_BUILD_STAMP): force-aws-lc-flags
endif

$(OPENSSL_BUILD_STAMP): aws-lc/$(AWS_LC_ARCHIVE) aws-lc/$(AWS_LC_ARCHIVE).sha256 \
		aws-lc/build.mk $(AWS_LC_FLAGS_FILE)
	cd aws-lc && sha256sum -c $(AWS_LC_ARCHIVE).sha256
	@touch "$(AWS_LC_PROVIDER_MARKER)"
	rm -rf aws-lc/build "$(SSL_PATH)"
	mkdir -p aws-lc/build
	tar --no-same-owner -xf aws-lc/$(AWS_LC_ARCHIVE) -C aws-lc/build
	CC="$(CC)" CXX="$(CXX)" \
		CFLAGS="$(CFLAGS) $(CPPFLAGS) $(OPENSSL_SANITIZER_LDFLAGS)" \
		CXXFLAGS="$(CXXFLAGS) $(CPPFLAGS) $(OPENSSL_SANITIZER_LDFLAGS)" \
		LDFLAGS="$(LDFLAGS) $(OPENSSL_SANITIZER_LDFLAGS)" \
		cmake -S $(AWS_LC_SOURCE) -B $(AWS_LC_CMAKE_DIR) $(AWS_LC_CMAKE_FLAGS)
	cmake --build $(AWS_LC_CMAKE_DIR) --target install --parallel $(NPROCS)
	@for output in $(AWS_LC_OUTPUTS); do test -s "$$output" || exit 1; done
	@nm -g --defined-only $(OPENSSL_STATIC_LIBS) | awk '\
		$$NF == "awslc_version_string" { crypto = 1 } \
		$$NF == "SSL_set_renegotiate_mode" { ssl = 1 } \
		END { exit !(crypto && ssl) }' || \
		{ echo "Expected unprefixed AWS-LC static libraries in $(SSL_LDIR)" >&2; exit 1; }
	@touch "$@"

.PHONY: libssl
libssl: $(OPENSSL_BUILD_STAMP)
