#include "proxysql.h"
#include "PgSQL_Data_Stream.h"
#include "cpp.h"
#include "openssl/x509v3.h"

// Declared in proxysql_admin.h. Kept as a free function to avoid pulling the
// admin class into this file; it only queues the listener reload.
extern void ProxySQL_request_restapi_reload();

static long
get_file_size (const char *filename) {
	FILE *fp;
	fp = fopen (filename, "rb");
	if (fp) {
		long size;
		if (fseek (fp, 0, SEEK_END) != 0) {
			size = 0;
		} else {
			size = ftell (fp);
			if (size == -1) {
				size = 0;
			}
		}
		fclose (fp);
		return size;
	} else
		return 0;
}

static char * load_file (const char *filename) {
	FILE *fp;
	char *buffer;
	long size;
	size = get_file_size (filename);
	if (0 == size)
		return NULL;
	fp = fopen (filename, "rb");
	if (! fp)
		return NULL;
	buffer = (char *)malloc (size + 1);
	if (! buffer) {
		fclose (fp);
		return NULL;
	}
	buffer[size] = '\0';
	if (size != (long)fread (buffer, 1, size, fp)) {
		free (buffer);
		buffer = NULL;
	}
	fclose (fp);
	return buffer;
}

static char *make_ssl_path(const char *datadir, const char *filename) {
	const std::string path = std::string(datadir) + "/" + filename;
	return l_strdup(path.c_str());
}

// absolute path of ssl files
static char *ssl_key_fp = NULL;
static char *ssl_cert_fp = NULL;
static char *ssl_ca_fp = NULL;

int callback_ssl_verify_peer(int ok, X509_STORE_CTX* ctx) {
	// for now only return 1
	return 1;
}

X509 * generate_x509(EVP_PKEY *pkey, const unsigned char *cn, uint32_t serial, int days, X509 *ca_x509, EVP_PKEY *ca_pkey) {
	int rc;
	X509 * x = NULL;
	X509_NAME * name= NULL;
	X509_EXTENSION* ext = NULL;
	if ((x = X509_new()) == NULL) {
		proxy_error("Unable to run X509_new()\n");
		exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
	}
	X509_set_version(x, 2);
	ASN1_INTEGER_set(X509_get_serialNumber(x), serial);
	X509_gmtime_adj(X509_get_notBefore(x), 0);
	X509_gmtime_adj(X509_get_notAfter(x), (long)60 * 60 * 24 * days);
	rc = X509_set_pubkey(x, pkey);
	if (rc==0){
		proxy_error("Unable to set pubkey: %s\n", ERR_error_string(ERR_get_error(),NULL));
		exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
	}
	name = X509_get_subject_name(x);

	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, cn, -1, -1, 0);

	if (ca_x509) {
		rc = X509_set_issuer_name(x, X509_get_subject_name(ca_x509));
	} else {
		rc = X509_set_issuer_name(x, name);
	}
	if (rc==0) {
		proxy_error("Unable to set issuer: %s\n", ERR_error_string(ERR_get_error(),NULL));
		exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
	}

#ifdef PROXYSQL_WOLFSSL
	BASIC_CONSTRAINTS constraints {};
	constraints.ca = ca_x509 == nullptr;
	ext = X509V3_EXT_i2d(NID_basic_constraints, 1, &constraints);
	if (ext) {
		// wolfSSL 5.9.4 leaves the basic constraints object's NID unset.
		ASN1_OBJECT* object = X509_EXTENSION_get_object(ext);
		object->type = NID_basic_constraints;
		object->nid = NID_basic_constraints;
	}
#else
	X509V3_CTX v3_ctx;
	X509V3_set_ctx(&v3_ctx, ca_x509 ? ca_x509 : x, x, NULL, NULL, 0);

	char leaf_constraints[] = "critical, CA:FALSE";
	char ca_constraints[] = "critical, CA:TRUE";
	ext = X509V3_EXT_conf_nid(
		NULL, &v3_ctx, NID_basic_constraints, ca_x509 ? leaf_constraints : ca_constraints);
#endif
	rc = ext ? X509_add_ext(x, ext, -1) : 0;
	X509_EXTENSION_free(ext);
	if (rc != 1) {
		proxy_error("Unable to set certificate extensions: %s\n", ERR_error_string(ERR_get_error(),NULL));
		exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
	}

	if (ca_pkey) {
		rc = X509_sign(x, ca_pkey, EVP_sha256());
	} else {
		rc = X509_sign(x, pkey, EVP_sha256());
	}
	if (rc==0) {
		proxy_error("Unable to X509 sign: %s\n", ERR_error_string(ERR_get_error(),NULL));
		exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
	}
	return x;
}

void write_x509(const char *filen, X509 *x) {
	BIO * x509file = NULL;
	x509file = BIO_new_file(filen, "w" );
	if (!x509file ) {
		proxy_error("Error on BIO_new_file\n");
		exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
	}
	if (!PEM_write_bio_X509( x509file, x)) {
		proxy_error("Error on PEM_write_bio_X509 for %s\n", filen);
		exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
	}
	BIO_free_all( x509file );
}

void write_rsa_key(const char *filen, EVP_PKEY *pkey) {
	BIO* pOut = BIO_new_file(filen, "w");
	if (!pOut) {
		proxy_error("Error on BIO_new_file\n");
		exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
	}
	if (!PEM_write_bio_PrivateKey(pOut, pkey, NULL, NULL, 0, NULL, NULL)) {
		proxy_error("Error on PEM_write_bio_PrivateKey for %s\n", filen);
		exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
	}
	BIO_free_all(pOut);
}


EVP_PKEY * proxy_key_read(const char *filen, bool bootstrap, std::string& msg) {
	EVP_PKEY * pkey = NULL;

	BIO * pIn = BIO_new_file(filen,"r");
	if (!pIn) {
		proxy_error("Error on BIO_new_file() while reading %s\n", filen);
		if (bootstrap == true) {
			exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
		} else {
			msg = "Error on BIO_new_file() while reading " + std::string(filen);
			return pkey;
		}
	}
	pkey = PEM_read_bio_PrivateKey( pIn , NULL, NULL,  NULL);
	if (pkey == NULL) {
		proxy_error("Error on PEM_read_bio_PrivateKey for %s\n", filen);
		if (bootstrap == true) {
			exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
		} else {
			msg = "Error on PEM_read_bio_PrivateKey() for " + std::string(filen);
			BIO_free(pIn);
			return pkey;
		}
	}
	BIO_free(pIn);
	return pkey;
}

X509 * proxy_read_x509(const char *filen, bool bootstrap, std::string& msg) {
	X509 * x = NULL;
	BIO * x509file = NULL;
	x509file = BIO_new_file(filen, "r" );
	if (!x509file ) {
		proxy_error("Error on BIO_new_file() while reading %s\n", filen);
		if (bootstrap == true) {
			exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
		} else {
			msg = "Error on BIO_new_file() while reading " + std::string(filen);
			return x;
		}
	}
	x = PEM_read_bio_X509( x509file, NULL, NULL, NULL);
	if (x == NULL) {
		proxy_error("Error on PEM_read_bio_X509 for %s\n", filen);
		if (bootstrap == true) {
			exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
		} else {
			msg = "Error on PEM_read_bio_X509() for " + std::string(filen);
			BIO_free_all(x509file);
			return x;
		}
	}
	BIO_free_all( x509file );
	return x;
}

// return 0 un success
int ssl_mkit(X509 **x509p, EVP_PKEY **pkeyp, int bits, int serial, int days, bool bootstrap, std::string& msg) {
	X509 *x1 = NULL;
	X509 *x2 = NULL;
	EVP_PKEY *pk = NULL;

	// relative path to datadir of ssl files
	const char * ssl_key_rp = (const char *)"proxysql-key.pem";
	const char * ssl_cert_rp = (const char *)"proxysql-cert.pem";
	const char * ssl_ca_rp = (const char *)"proxysql-ca.pem";

	// how many files exists ?
	int nfiles = 0;
	bool ssl_key_exists = true;
	bool ssl_cert_exists = true;
	bool ssl_ca_exists = true;

	// check if files exists
	if (bootstrap == true) {
		ssl_key_fp = make_ssl_path(GloVars.datadir, ssl_key_rp);
		if (ssl_key_fp == NULL) {
			msg = "Unable to allocate memory for the TLS key path";
			return 1;
		}
	}
	if (access(ssl_key_fp, R_OK)) {
		ssl_key_exists = false;
	}

	if (bootstrap == true) {
		ssl_cert_fp = make_ssl_path(GloVars.datadir, ssl_cert_rp);
		if (ssl_cert_fp == NULL) {
			l_free(0, ssl_key_fp);
			ssl_key_fp = NULL;
			msg = "Unable to allocate memory for the TLS certificate path";
			return 1;
		}
	}
	if (access(ssl_cert_fp, R_OK)) {
		ssl_cert_exists = false;
	}

	if (bootstrap == true) {
		ssl_ca_fp = make_ssl_path(GloVars.datadir, ssl_ca_rp);
		if (ssl_ca_fp == NULL) {
			l_free(0, ssl_key_fp);
			l_free(0, ssl_cert_fp);
			ssl_key_fp = NULL;
			ssl_cert_fp = NULL;
			msg = "Unable to allocate memory for the TLS CA path";
			return 1;
		}
	}
	if (access(ssl_ca_fp, R_OK)) {
		ssl_ca_exists = false;
	}

	nfiles += (ssl_key_exists ? 1 : 0);
	nfiles += (ssl_cert_exists ? 1 : 0);
	nfiles += (ssl_ca_exists ? 1 : 0);

	if (
		(bootstrap == true && (nfiles != 0 && nfiles != 3))
		||
		(bootstrap == false && (nfiles != 3))
	) {
		if (bootstrap == true) {
			proxy_error("Only some SSL files are present. Either all files are present, or none. Exiting.\n");
		} else {
			proxy_error("Aborting PROXYSQL RELOAD TLS because not all SSL files are present\n");
		}
		proxy_error("%s : %s\n" , ssl_key_rp, (ssl_key_exists ? (char *)"YES" : (char *)"NO"));
		proxy_error("%s : %s\n" , ssl_cert_rp, (ssl_cert_exists ? (char *)"YES" : (char *)"NO"));
		proxy_error("%s : %s\n" , ssl_ca_rp, (ssl_ca_exists ? (char *)"YES" : (char *)"NO"));

		if (bootstrap == true) {
			exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
		} else {
			msg = "RELOAD TLS failed: " + std::to_string(nfiles) + " TLS files are present. Expected: 3";
			return 1;
		}
	}

	if (bootstrap == true && nfiles == 0) {
		proxy_info("No SSL keys/certificates found in datadir (%s). Generating new keys/certificates.\n", GloVars.datadir);
		if ((pkeyp == NULL) || (*pkeyp == NULL)) {
#if defined(OPENSSL_IS_AWSLC) || defined(PROXYSQL_WOLFSSL)
			EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
#else
			EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
#endif
			if (!ctx) {
				proxy_error("Unable to create EVP_PKEY_CTX for RSA\n");
				exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
			}
			if (EVP_PKEY_keygen_init(ctx) <= 0) {
				proxy_error("Unable to initialize EVP_PKEY keygen\n");
				EVP_PKEY_CTX_free(ctx);
				exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
			}
			if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) {
				proxy_error("Unable to set RSA key size\n");
				EVP_PKEY_CTX_free(ctx);
				exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
			}
			if (EVP_PKEY_keygen(ctx, &pk) <= 0) {
				proxy_error("Unable to generate RSA key: %s\n", ERR_error_string(ERR_get_error(), NULL));
				EVP_PKEY_CTX_free(ctx);
				exit(EXIT_SUCCESS); // we exit gracefully to avoid being restarted
			}
			EVP_PKEY_CTX_free(ctx);
		} else
			pk = *pkeyp;

		write_rsa_key(ssl_key_fp, pk);

		time_t t = time(NULL);
		x1 = generate_x509(pk, (const unsigned char *)"ProxySQL_Auto_Generated_CA_Certificate", t, 3650, NULL, NULL);
		write_x509(ssl_ca_fp, x1);
		x2 = generate_x509(pk, (const unsigned char *)"ProxySQL_Auto_Generated_Server_Certificate", t, 3650, x1, pk);
		write_x509(ssl_cert_fp, x2);
		// The CA is only needed while generating the server certificate.
		X509_free(x1);
	} else {
		proxy_info("SSL keys/certificates found in datadir (%s): loading them.\n", GloVars.datadir);
		if (bootstrap == true) {
			// during bootstrap we just call the reads
			// if the read fails during bootstrap, proxysql immediately exists
			pk = proxy_key_read(ssl_key_fp, bootstrap, msg);
			x2 = proxy_read_x509(ssl_cert_fp, bootstrap, msg);
		} else {
			pk = proxy_key_read(ssl_key_fp, bootstrap, msg);
			if (pk) {
				x2 = proxy_read_x509(ssl_cert_fp, bootstrap, msg);
			}
			// note that this is only relevant during PROXYSQL RELOAD TLS
			if (pk == NULL || x2 == NULL) {
				return 1;
			}
		}
	}
	*x509p = x2;
	*pkeyp = pk;

	if (bootstrap == true) {
		// AWS-LC has no finite-field DHE cipher suites and its DH auto
		// compatibility function always fails.
#ifndef OPENSSL_IS_AWSLC
		if (SSL_CTX_set_dh_auto(GloVars.global.ssl_ctx, 1) == 0) {
			proxy_error("Error in SSL while initializing DH: %s . Shutting down.\n",ERR_error_string(ERR_get_error(), NULL));
			exit(EXIT_SUCCESS); // EXIT_SUCCESS to avoid a restart loop
		}
#endif
	} else {
		SSL_METHOD *ssl_method;
#ifdef PROXYSQL_WOLFSSL
		ssl_method = (SSL_METHOD *)TLS_method();
#else
		ssl_method = (SSL_METHOD *)TLS_server_method();
#endif
		GloVars.global.tmp_ssl_ctx = SSL_CTX_new(ssl_method);
#if defined(OPENSSL_IS_AWSLC) || defined(PROXYSQL_WOLFSSL)
		if (!GloVars.global.tmp_ssl_ctx ||
			!SSL_CTX_set_min_proto_version(GloVars.global.tmp_ssl_ctx, TLS1_2_VERSION)) {
			SSL_CTX_free(GloVars.global.tmp_ssl_ctx);
			GloVars.global.tmp_ssl_ctx = nullptr;
			msg = "RELOAD TLS failed: unable to initialize a TLS 1.2 context";
			return 1;
		}
#endif
#ifdef PROXYSQL31
		pgsql_install_alpn(GloVars.global.tmp_ssl_ctx);
#endif

#ifndef OPENSSL_IS_AWSLC
		if (SSL_CTX_set_dh_auto(GloVars.global.ssl_ctx, 1) == 0) {
			proxy_error("Error in SSL while initializing DH: %s . Shutting down.\n",ERR_error_string(ERR_get_error(), NULL));
			proxy_error("Aborting PROXYSQL RELOAD TLS. Error in SSL while initializing DH: %s\n",ERR_error_string(ERR_get_error(), NULL));
			msg = "RELOAD TLS failed: Error initializing DH. ";
			msg += ERR_error_string(ERR_get_error(), NULL);
			return 1;
		}
#endif
	}

	return 0;
}

int ProxySQL_create_or_load_TLS(bool bootstrap, std::string& msg) {
	BIO *bio_err;
	X509 *x509 = NULL;
	EVP_PKEY *pkey = NULL;

	int ret = 0;

	bio_err = BIO_new_fp(stderr, BIO_NOCLOSE);

	if (bootstrap == true) {
		// this is legacy code, when keys are loaded only during bootstrap
		if (ssl_mkit(&x509, &pkey, 2048, 0, 730, true, msg) != 0) {
			proxy_error("Unable to initialize SSL. Shutting down...\n");
			exit(EXIT_SUCCESS); // we exit gracefully to not be restarted
		}

		if ( SSL_CTX_use_certificate(GloVars.global.ssl_ctx, x509) <= 0 ) {
			ERR_print_errors_fp(stderr);
			proxy_error("Unable to use SSL certificate. Shutting down...\n");
			exit(EXIT_SUCCESS); // we exit gracefully to not be restarted
		}
		if ( SSL_CTX_use_PrivateKey(GloVars.global.ssl_ctx, pkey) <= 0 ) {
			ERR_print_errors_fp(stderr);
			proxy_error("Unable to use SSL key. Shutting down...\n");
			exit(EXIT_SUCCESS); // we exit gracefully to not be restarted
		}
		if ( !SSL_CTX_check_private_key(GloVars.global.ssl_ctx) ) {
			proxy_error("Private key does not match the public certificate\n");
			exit(EXIT_SUCCESS); // we exit gracefully to not be restarted
		}
		GloVars.global.ssl_key_pem_mem = load_file(ssl_key_fp);
        GloVars.global.ssl_cert_pem_mem = load_file(ssl_cert_fp);

		// We set the locations for the certificates to be used for
		// verifications purposes.
		if (!SSL_CTX_load_verify_locations(GloVars.global.ssl_ctx, ssl_ca_fp, GloVars.datadir)) {
			proxy_error("Unable to load CA certificates location for verification. Shutting down\n");
		}

		// Completely disable session tickets and session-cache. SSL sessions resume/tickets aren't supported
		// right now, so disabling them shouldn't have negative effects. On the other hand, enabling them can
		// lead to invalid SSL handshakes when the client tries to reuse a previously issued session ticket.
		// In this scenario an invalid handshake will take place, and the client will be disconnected. Some
		// clients (MySQL > 8.0.29) attempt session reuses during reconnect operations.
		SSL_CTX_set_options(GloVars.global.ssl_ctx, SSL_OP_NO_TICKET);
		SSL_CTX_set_session_cache_mode(GloVars.global.ssl_ctx, SSL_SESS_CACHE_OFF);
#ifdef PROXYSQL_WOLFSSL
		SSL_CTX_set_num_tickets(GloVars.global.ssl_ctx, 0);
#endif

		// Store TLS file paths and tracking info for stats table
		{
			std::lock_guard<std::mutex> lock(GloVars.global.ssl_mutex);
			free(GloVars.global.tls_key_file);
			GloVars.global.tls_key_file = ssl_key_fp ? strdup(ssl_key_fp) : NULL;
			free(GloVars.global.tls_cert_file);
			GloVars.global.tls_cert_file = ssl_cert_fp ? strdup(ssl_cert_fp) : NULL;
			free(GloVars.global.tls_ca_file);
			GloVars.global.tls_ca_file = ssl_ca_fp ? strdup(ssl_ca_fp) : NULL;
			GloVars.global.tls_load_count++;
			GloVars.global.tls_last_load_timestamp = time(NULL);
			GloVars.global.tls_last_load_ok = true;
		}
	} else {
		// here we use global.tmp_ssl_ctx instead of global.ssl_ctx
		// because we will try to swap at the end
		if (ssl_mkit(&x509, &pkey, 2048, 0, 730, false, msg) == 0) { // 0 on success
			if (SSL_CTX_use_certificate(GloVars.global.tmp_ssl_ctx, x509) == 1) { // 1 on success
					if (SSL_CTX_use_PrivateKey(GloVars.global.tmp_ssl_ctx, pkey) == 1) { // 1 on success
						if (SSL_CTX_check_private_key(GloVars.global.tmp_ssl_ctx) == 1) { // 1 on success
							if (SSL_CTX_load_verify_locations(GloVars.global.tmp_ssl_ctx, ssl_ca_fp, GloVars.datadir) == 1) { // 1 on success

							// take the mutex
							std::lock_guard<std::mutex> lock(GloVars.global.ssl_mutex);
							// note: we don't free the current SSL context, perhaps used by some connections
							// swap the SSL context
							GloVars.global.ssl_ctx = GloVars.global.tmp_ssl_ctx;
							GloVars.global.tmp_ssl_ctx = NULL;
							free(GloVars.global.ssl_key_pem_mem);
							free(GloVars.global.ssl_cert_pem_mem);
							GloVars.global.ssl_key_pem_mem = load_file(ssl_key_fp);
        					GloVars.global.ssl_cert_pem_mem = load_file(ssl_cert_fp);
							// Update TLS tracking fields for stats table (under ssl_mutex)
							free(GloVars.global.tls_key_file);
							GloVars.global.tls_key_file = ssl_key_fp ? strdup(ssl_key_fp) : NULL;
							free(GloVars.global.tls_cert_file);
							GloVars.global.tls_cert_file = ssl_cert_fp ? strdup(ssl_cert_fp) : NULL;
							free(GloVars.global.tls_ca_file);
							GloVars.global.tls_ca_file = ssl_ca_fp ? strdup(ssl_ca_fp) : NULL;
							GloVars.global.tls_load_count++;
							GloVars.global.tls_last_load_timestamp = time(NULL);
							GloVars.global.tls_last_load_ok = true;

							} else {
								proxy_error("Failed to load location of CA certificates for verification\n");
								msg = "Unable to load CA certificates location for verification";
								ret = 1;
							}
						} else {
							proxy_error("Private key does not match the public certificate\n");
							msg = "Private key does not match the public certificate";
							ret = 1;
						}
					} else {
						ERR_print_errors_fp(stderr);
						proxy_error("Unable to use SSL key\n");
						msg = "Unable to use SSL key";
						ret = 1;
					}
			} else {
				ERR_print_errors_fp(stderr);
				proxy_error("Unable to use SSL certificate\n");
				msg = "Unable to use SSL certificate";
				ret = 1;
			}
		} else {
			proxy_error("Unable to initialize SSL\n");
			if (msg.length() == 0) {
				msg = "Unable to initialize SSL";
			}
			ret = 1;
		}
	}
	if (ret == 0) {
		SSL_CTX_set_verify(GloVars.global.ssl_ctx, SSL_VERIFY_PEER|SSL_VERIFY_CLIENT_ONCE, callback_ssl_verify_peer);
		// Completely disable session tickets and session-cache. See comment above.
		SSL_CTX_set_options(GloVars.global.ssl_ctx, SSL_OP_NO_TICKET);
		SSL_CTX_set_session_cache_mode(GloVars.global.ssl_ctx, SSL_SESS_CACHE_OFF);
#ifdef PROXYSQL_WOLFSSL
		SSL_CTX_set_num_tickets(GloVars.global.ssl_ctx, 0);
#endif
	} else if (!bootstrap) {
		// Record reload failure in TLS tracking stats
		std::lock_guard<std::mutex> lock(GloVars.global.ssl_mutex);
		GloVars.global.tls_load_count++;
		GloVars.global.tls_last_load_timestamp = time(NULL);
		GloVars.global.tls_last_load_ok = false;
	}
	if (ret == 0 && !bootstrap) {
		// Queue the REST listener restart on its lifecycle worker. A /sync
		// handler may itself be the caller of PROXYSQL RELOAD TLS, so waiting
		// for the listener here would deadlock MHD_stop_daemon.
		ProxySQL_request_restapi_reload();
	}
	X509_free(x509);
	EVP_PKEY_free(pkey);


	BIO_free(bio_err);
	return ret;
}
