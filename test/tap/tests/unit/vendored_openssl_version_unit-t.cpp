#include "tap.h"

#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#ifdef OPENSSL_IS_AWSLC
#include <openssl/service_indicator.h>
#elif defined(PROXYSQL_WOLFSSL)
#include <wolfssl/version.h>
#endif

#include <string>

#ifndef PROXYSQL_VENDORED_OPENSSL_VERSION
#error "PROXYSQL_VENDORED_OPENSSL_VERSION must be supplied by the build"
#endif

int main() {
#ifdef OPENSSL_IS_AWSLC
	plan(2);
	ok(std::string(OpenSSL_version(OPENSSL_VERSION)) == AWSLC_VERSION_STRING,
		"embedded runtime reports %s", AWSLC_VERSION_STRING);
	ok(OpenSSL_version_num() == OPENSSL_VERSION_NUMBER,
		"embedded runtime reports the AWS-LC header compatibility version");
#elif defined(PROXYSQL_WOLFSSL)
	plan(2);
	ok(std::string(LIBWOLFSSL_VERSION_STRING) == "5.9.4", "vendored headers report wolfSSL 5.9.4");
	ok(std::string(wolfSSL_lib_version()) == LIBWOLFSSL_VERSION_STRING,
		"embedded runtime matches the wolfSSL header version");
#else
	const std::string expected_version { PROXYSQL_VENDORED_OPENSSL_VERSION };
	const std::string expected_runtime_prefix { "OpenSSL " + expected_version };
	const std::string header_version { OPENSSL_VERSION_STR };
	const std::string runtime_version { OpenSSL_version(OPENSSL_VERSION) };
	const unsigned long runtime_version_num { OpenSSL_version_num() };

	plan(6);
	ok(expected_version == "3.5.10", "build pin is OpenSSL 3.5.10");
	ok(header_version == expected_version,
		"vendored headers report OpenSSL %s", expected_version.c_str());
	ok(runtime_version.rfind(expected_runtime_prefix, 0) == 0,
		"embedded runtime reports %s", expected_runtime_prefix.c_str());
	ok((runtime_version_num >> 28) == 3, "embedded runtime major version is 3");
	ok(((runtime_version_num & 0x0FF00000L) >> 20) == 5,
		"embedded runtime minor version is 5");
	ok(((runtime_version_num & 0x00000FF0L) >> 4) == 10,
		"embedded runtime patch version is 10");

#endif
	return exit_status();
}
