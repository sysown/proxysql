/*
 * PgBouncer - Lightweight connection pooler for PostgreSQL.
 *
 * Copyright (c) 2007-2009  Marko Kreen, Skype Technologies OÜ
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * SCRAM support
 */

#include "postgres_fe.h"

#include "scram-internal.h"
#include "scram.h"
#include "scram_hmac_cached.h"
#include "openssl/crypto.h"
#include "openssl/rand.h"
#include "common/base64.h"
#include "common/saslprep.h"
#include "common/scram-common.h"

#include <stdio.h>
#include <pthread.h>

#define MAX_ERROR_LENGTH 256

// Define thread-local storage for the error buffer
static __thread char errorBuffer[MAX_ERROR_LENGTH];

/*
 * SCRAM verifier cache for plaintext passwords.
 *
 * When ProxySQL stores plaintext passwords, every SCRAM exchange runs the
 * full PBKDF2 (4096 HMAC iterations).  This cache remembers the generated
 * SCRAM verifier after the first successful auth, so subsequent connections
 * skip PBKDF2 entirely — just like when a SCRAM verifier is stored directly.
 *
 * Thread safety: each thread has its own cache (thread-local).  The first
 * connection per thread per user pays the PBKDF2 cost; all subsequent ones
 * are fast.
 *
 * Cache invalidation: a global generation counter is atomically incremented
 * by scram_cache_invalidate() when pgsql_users are reloaded.  Each thread
 * checks its local generation on lookup; if stale, the entire cache is
 * cleared and rebuilt from scratch.
 */
#define SCRAM_VERIFIER_CACHE_SLOTS 64

struct scram_verifier_cache_entry {
	char *password;		/* plaintext password (key) */
	char *verifier;		/* SCRAM-SHA-256$... verifier (value) */
};

static uint64_t scram_cache_generation = 0;
static __thread uint64_t scram_my_generation = 0;
static __thread struct scram_verifier_cache_entry scram_verifier_cache[SCRAM_VERIFIER_CACHE_SLOTS];
static __thread int scram_verifier_cache_count = 0;

static void scram_cache_clear(void)
{
	for (int i = 0; i < scram_verifier_cache_count; i++) {
		free(scram_verifier_cache[i].password);
		free(scram_verifier_cache[i].verifier);
	}
	scram_verifier_cache_count = 0;
}

static const char *scram_cache_lookup(const char *password)
{
	uint64_t gen = __atomic_load_n(&scram_cache_generation, __ATOMIC_RELAXED);
	if (scram_my_generation != gen) {
		scram_cache_clear();
		scram_my_generation = gen;
	}
	for (int i = 0; i < scram_verifier_cache_count; i++) {
		if (strcmp(scram_verifier_cache[i].password, password) == 0)
			return scram_verifier_cache[i].verifier;
	}
	return NULL;
}

void scram_cache_invalidate(void)
{
	__atomic_add_fetch(&scram_cache_generation, 1, __ATOMIC_RELAXED);
}

static bool scram_cache_store(const char *password, const char *verifier)
{
	if (scram_verifier_cache_count >= SCRAM_VERIFIER_CACHE_SLOTS)
		return false;
	scram_verifier_cache[scram_verifier_cache_count].password = strdup(password);
	scram_verifier_cache[scram_verifier_cache_count].verifier = strdup(verifier);
	if (!scram_verifier_cache[scram_verifier_cache_count].password ||
		!scram_verifier_cache[scram_verifier_cache_count].verifier) {
		free(scram_verifier_cache[scram_verifier_cache_count].password);
		free(scram_verifier_cache[scram_verifier_cache_count].verifier);
		return false;
	}
	scram_verifier_cache_count++;
	return true;
}

static char *build_scram_verifier(const ScramState *scram_state)
{
	int encoded_stored_len = pg_b64_enc_len(SCRAM_KEY_LEN);
	int encoded_server_len = pg_b64_enc_len(SCRAM_KEY_LEN);
	char *encoded_stored = malloc(encoded_stored_len + 1);
	char *encoded_server = malloc(encoded_server_len + 1);
	if (!encoded_stored || !encoded_server) goto failed;

	encoded_stored_len = pg_b64_encode(scram_state->StoredKey,
		SCRAM_KEY_LEN, encoded_stored, encoded_stored_len);
	if (encoded_stored_len < 0) goto failed;
	encoded_stored[encoded_stored_len] = '\0';

	encoded_server_len = pg_b64_encode(scram_state->ServerKey,
		SCRAM_KEY_LEN, encoded_server, encoded_server_len);
	if (encoded_server_len < 0) goto failed;
	encoded_server[encoded_server_len] = '\0';

	int maxlen = 64 + strlen(scram_state->salt) + encoded_stored_len + encoded_server_len;
	char *result = malloc(maxlen);
	if (!result) goto failed;
	snprintf(result, maxlen, "SCRAM-SHA-256$%d:%s$%s:%s",
		scram_state->iterations, scram_state->salt,
		encoded_stored, encoded_server);

	free(encoded_stored);
	free(encoded_server);
	return result;
failed:
	free(encoded_stored);
	free(encoded_server);
	return NULL;
}

const char* scram_error() {
	return errorBuffer;
}

void scram_reset_error() {
	errorBuffer[0] = '\0';
}

static size_t my_strlcat(char* dst, const char* src, size_t siz)
{
	char* d = dst;
	const char* s = src;
	size_t n = siz;
	size_t dlen;

	/* Find the end of dst and adjust bytes left but don't go past end */
	while (n-- != 0 && *d != '\0')
		d++;
	dlen = d - dst;
	n = siz - dlen;

	if (n == 0)
		return(dlen + strlen(s));
	while (*s != '\0') {
		if (n != 1) {
			*d++ = *s;
			n--;
		}
		s++;
	}
	*d = '\0';

	return(dlen + (s - src));	/* count does not include NUL */
}


static int get_random_bytes(unsigned char* buffer, int length) {

	if (RAND_bytes(buffer, length) != 1) {
		return -1;
	}
	return 0;
}

static bool calculate_client_proof(ScramState *scram_state,
				   const PgCredentials *credentials,
				   const char *salt,
				   int saltlen,
				   int iterations,
				   const char *client_final_message_without_proof,
				   uint8_t *result);


/*
 * Initialize a new SCRAM state.
 *
 * This function allocates memory for a new ScramState struct and initializes its fields.
 * The client_nonce, client_first_message_bare, client_final_message_without_proof,
 * server_nonce, server_first_message, SaltedPassword, salt, ClientKey, StoredKey,
 * and ServerKey fields are set to NULL or zeroed out.
 *
 * Returns a pointer to the newly initialized ScramState struct, or NULL if memory allocation fails.
 */
ScramState* scram_state_init() {
    ScramState* scram_state = (ScramState*)malloc(sizeof(ScramState));
    if (scram_state != NULL) {
        scram_state->client_nonce = NULL;
        scram_state->client_first_message_bare = NULL;
        scram_state->client_final_message_without_proof = NULL;
        scram_state->server_nonce = NULL;
        scram_state->server_first_message = NULL;
        scram_state->SaltedPassword = NULL;
        scram_state->cbind_flag = 'n';
        scram_state->adhoc = false;
        scram_state->iterations = 0;
        scram_state->salt = NULL;
        memset(scram_state->ClientKey, 0, sizeof(scram_state->ClientKey));
        memset(scram_state->StoredKey, 0, sizeof(scram_state->StoredKey));
        memset(scram_state->ServerKey, 0, sizeof(scram_state->ServerKey));
        scram_state->client_cbind_input = NULL;
        scram_state->client_cbind_input_len = 0;
    }
    return scram_state;
}

/*
 * free SCRAM state info after auth is done
 */
void free_scram_state(ScramState *scram_state)
{
	if (scram_state != NULL) {
		free(scram_state->client_nonce);
		free(scram_state->client_first_message_bare);
		free(scram_state->client_final_message_without_proof);
		free(scram_state->server_nonce);
		free(scram_state->server_first_message);
		free(scram_state->client_cbind_input);
		free(scram_state->SaltedPassword);
		free(scram_state->salt);
		memset(scram_state, 0, sizeof(*scram_state));

		free(scram_state);
	}
}

static bool is_scram_printable(char *p)
{
	/*------
	 * Printable characters, as defined by SCRAM spec: (RFC 5802)
	 *
	 *  printable       = %x21-2B / %x2D-7E
	 *                    ;; Printable ASCII except ",".
	 *                    ;; Note that any "printable" is also
	 *                    ;; a valid "value".
	 *------
	 */
	for (; *p; p++)
		if (*p < 0x21 || *p > 0x7E || *p == 0x2C /* comma */)
			return false;

	return true;
}

static char *sanitize_char(char c)
{
	static char buf[5];

	if (c >= 0x21 && c <= 0x7E)
		snprintf(buf, sizeof(buf), "'%c'", c);
	else
		snprintf(buf, sizeof(buf), "0x%02x", (unsigned char) c);
	return buf;
}

/*
 * Read value for an attribute part of a SCRAM message.
 */
static char *read_attr_value(char **input, char attr)
{
	char *begin = *input;
	char *end;

	if (*begin != attr) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (attribute \"%c\" expected)", attr);
		return NULL;
	}
	begin++;

	if (*begin != '=') {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (expected \"=\" after attribute \"%c\")",
			attr);
		return NULL;
	}
	begin++;

	end = begin;
	while (*end && *end != ',')
		end++;

	if (*end) {
		*end = '\0';
		*input = end + 1;
	} else {
		*input = end;
	}

	return begin;
}

/*
 * Read the next attribute and value in a SCRAM exchange message.
 *
 * Returns NULL if there is no attribute.
 */
static char *read_any_attr(char **input, char *attr_p)
{
	char *begin = *input;
	char *end;
	char attr = *begin;

	if (!((attr >= 'A' && attr <= 'Z') ||
	      (attr >= 'a' && attr <= 'z'))) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (attribute expected, but found invalid character \"%s\")",
			sanitize_char(attr));
		return NULL;
	}
	if (attr_p)
		*attr_p = attr;
	begin++;

	if (*begin != '=') {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (expected character \"=\" after attribute \"%c\")",
			   attr);
		return NULL;
	}
	begin++;

	end = begin;
	while (*end && *end != ',')
		end++;

	if (*end) {
		*end = '\0';
		*input = end + 1;
	} else {
		*input = end;
	}

	return begin;
}

/*
 * Parse and validate format of given SCRAM secret.
 *
 * Returns true if the SCRAM secret has been parsed, and false otherwise.
 */
static bool parse_scram_secret(const char *secret, int *iterations, char **salt,
			       uint8_t *stored_key, uint8_t *server_key)
{
	char *s;
	char *p;
	char *scheme_str;
	char *salt_str;
	char *iterations_str;
	char *storedkey_str;
	char *serverkey_str;
	int decoded_len;
	uint8_t *decoded_salt_buf;
	uint8_t *decoded_stored_buf = NULL;
	uint8_t *decoded_server_buf = NULL;

	/*
	 * The secret is of form:
	 *
	 * SCRAM-SHA-256$<iterations>:<salt>$<storedkey>:<serverkey>
	 */
	s = strdup(secret);
	if (!s)
		goto invalid_secret;
	char *saveptr;
	if ((scheme_str = strtok_r(s, "$", &saveptr)) == NULL)
		goto invalid_secret;
	if ((iterations_str = strtok_r(NULL, ":", &saveptr)) == NULL)
		goto invalid_secret;
	if ((salt_str = strtok_r(NULL, "$", &saveptr)) == NULL)
		goto invalid_secret;
	if ((storedkey_str = strtok_r(NULL, ":", &saveptr)) == NULL)
		goto invalid_secret;
	if ((serverkey_str = strtok_r(NULL, "", &saveptr)) == NULL)
		goto invalid_secret;

	/* Parse the fields */
	if (strcmp(scheme_str, "SCRAM-SHA-256") != 0)
		goto invalid_secret;

	errno = 0;
	*iterations = strtol(iterations_str, &p, 10);
	if (*p || errno != 0)
		goto invalid_secret;

	/*
	 * Verify that the salt is in Base64-encoded format, by decoding it,
	 * although we return the encoded version to the caller.
	 */
	decoded_len = pg_b64_dec_len(strlen(salt_str));
	decoded_salt_buf = malloc(decoded_len);
	if (!decoded_salt_buf)
		goto invalid_secret;
	decoded_len = pg_b64_decode(salt_str, strlen(salt_str), decoded_salt_buf, decoded_len);
	free(decoded_salt_buf);
	if (decoded_len < 0)
		goto invalid_secret;
	*salt = strdup(salt_str);
	if (!*salt)
		goto invalid_secret;

	/*
	 * Decode StoredKey and ServerKey.
	 */
	decoded_len = pg_b64_dec_len(strlen(storedkey_str));
	decoded_stored_buf = malloc(decoded_len);
	if (!decoded_stored_buf)
		goto invalid_secret;
	decoded_len = pg_b64_decode(storedkey_str, strlen(storedkey_str), decoded_stored_buf, decoded_len);
	if (decoded_len != SCRAM_KEY_LEN)
		goto invalid_secret;
	memcpy(stored_key, decoded_stored_buf, SCRAM_KEY_LEN);

	decoded_len = pg_b64_dec_len(strlen(serverkey_str));
	decoded_server_buf = malloc(decoded_len);
	decoded_len = pg_b64_decode(serverkey_str, strlen(serverkey_str),
				    decoded_server_buf, decoded_len);
	if (decoded_len != SCRAM_KEY_LEN)
		goto invalid_secret;
	memcpy(server_key, decoded_server_buf, SCRAM_KEY_LEN);

	free(decoded_stored_buf);
	free(decoded_server_buf);
	free(s);
	return true;

invalid_secret:
	free(decoded_stored_buf);
	free(decoded_server_buf);
	free(s);
	free(*salt);
	*salt = NULL;
	return false;
}

#define MD5_PASSWD_CHARSET "0123456789abcdef"
#define MD5_PASSWD_LEN  35
/*
 * What kind of a password type is 'shadow_pass'?
 */
PasswordType get_password_type(const char *shadow_pass)
{
	char *encoded_salt = NULL;
	int iterations;
	uint8_t stored_key[SCRAM_KEY_LEN];
	uint8_t server_key[SCRAM_KEY_LEN];

	if (strncmp(shadow_pass, "md5", 3) == 0 &&
	    strlen(shadow_pass) == MD5_PASSWD_LEN &&
	    strspn(shadow_pass + 3, MD5_PASSWD_CHARSET) == MD5_PASSWD_LEN - 3)
		return PASSWORD_TYPE_MD5;
	if (parse_scram_secret(shadow_pass, &iterations, &encoded_salt,
			       stored_key, server_key)) {
		free(encoded_salt);
		return PASSWORD_TYPE_SCRAM_SHA_256;
	}
	free(encoded_salt);
	return PASSWORD_TYPE_PLAINTEXT;
}

/*
 * Functions for communicating as a client with the server
 */
char *build_client_first_message(ScramState *scram_state)
{
	uint8_t raw_nonce[SCRAM_RAW_NONCE_LEN + 1];
	int encoded_len;
	size_t len;
	char *result = NULL;

	if (get_random_bytes(raw_nonce, SCRAM_RAW_NONCE_LEN) < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not generate random nonce");
		goto failed;
	}

	encoded_len = pg_b64_enc_len(SCRAM_RAW_NONCE_LEN);
	scram_state->client_nonce = malloc(encoded_len + 1);
	if (scram_state->client_nonce == NULL)
		goto failed;
	encoded_len = pg_b64_encode(raw_nonce, SCRAM_RAW_NONCE_LEN, scram_state->client_nonce, encoded_len);
	if (encoded_len < 0)
		goto failed;
	scram_state->client_nonce[encoded_len] = '\0';

	/* gs2 header: "n,," for plain SCRAM, "p=tls-server-end-point,," when the
	 * caller installed a channel-binding input (SCRAM-SHA-256-PLUS). Its length
	 * drives BOTH the allocation and the offset used to derive
	 * client_first_message_bare, so the two cannot disagree.
	 *
	 * Previously the buffer was sized for the 8-char plain prefix "n,,n=,r=",
	 * which silently truncated the 29-char channel-bound message, and the bare
	 * message was taken as "result + 3", which skipped only 3 of the 24 header
	 * bytes and corrupted the AuthMessage the client proof is computed over.
	 *
	 * The PostgreSQL convention is an empty SCRAM username (the real username
	 * travels in the StartupMessage), hence "n=".
	 */
	{
		const char *gs2 = (scram_state->client_cbind_input != NULL)
					? "p=tls-server-end-point,," : "n,,";
		const size_t gs2_len = strlen(gs2);

		/* gs2 + "n=,r=" (5) + nonce + NUL. For the plain header this is
		 * 3 + 5 + nonce + 1, identical to the previous 8 + nonce + 1. */
		len = gs2_len + 5 + strlen(scram_state->client_nonce) + 1;
		result = malloc(len);
		if (result == NULL)
			goto failed;
		snprintf(result, len, "%sn=,r=%s", gs2, scram_state->client_nonce);

		scram_state->client_first_message_bare = strdup(result + gs2_len);
	}
	if (scram_state->client_first_message_bare == NULL)
		goto failed;

	return result;

failed:
	free(result);
	free(scram_state->client_nonce);
	scram_state->client_nonce = NULL;
	free(scram_state->client_first_message_bare);
	scram_state->client_first_message_bare = NULL;
	return NULL;
}

char *build_client_final_message(ScramState *scram_state,
				 const PgCredentials *credentials,
				 const char *server_nonce,
				 const char *salt,
				 int saltlen,
				 int iterations)
{
	char buf[512];
	size_t len;
	uint8_t client_proof[SCRAM_KEY_LEN];
	int enclen;

	if (scram_state->client_cbind_input != NULL) {
		/* Channel-bound client: c=base64(gs2-header || cbind-data).
		 * The gs2 header "p=tls-server-end-point,," is 24 bytes, so the
		 * cbind input is at most 24 + 64 (max digest we accept) = 88 bytes;
		 * base64-encoded = 4*ceil(88/3) = 120 chars, 121 with the NUL that
		 * is written below -- so b64[128] has 7 bytes of headroom. The full
		 * prefix "c=<b64>,r=<server_nonce>" easily fits in 512. */
		char b64[128];
		int blen = pg_b64_encode((const uint8_t *)scram_state->client_cbind_input,
					 scram_state->client_cbind_input_len,
					 b64, sizeof(b64));
		if (blen < 0)
			goto failed;
		b64[blen] = '\0';
		snprintf(buf, sizeof(buf), "c=%s,r=%s", b64, server_nonce);
	} else {
		snprintf(buf, sizeof(buf), "c=biws,r=%s", server_nonce);
	}

	scram_state->client_final_message_without_proof = strdup(buf);
	if (scram_state->client_final_message_without_proof == NULL)
		goto failed;

	if (!calculate_client_proof(scram_state, credentials,
				    salt, saltlen, iterations, buf,
				    client_proof))
		goto failed;

	len = my_strlcat(buf, ",p=", sizeof(buf));
	enclen = pg_b64_enc_len(sizeof(client_proof));
	enclen = pg_b64_encode(client_proof,
			       SCRAM_KEY_LEN,
			       buf + len, enclen);
	if (enclen < 0)
		goto failed;
	len += enclen;
	buf[len] = '\0';

	return strdup(buf);
failed:
	return NULL;
}

bool read_server_first_message(ScramState* scram_state, char *input,
			       char **server_nonce_p, char **salt_p, int *saltlen_p, int *iterations_p)
{
	char *server_nonce;
	char *encoded_salt;
	char *salt = NULL;
	int saltlen;
	char *iterations_str;
	char *endptr;
	int iterations;

	scram_state->server_first_message = strdup(input);
	if (scram_state->server_first_message == NULL)
		goto failed;

	server_nonce = read_attr_value(&input, 'r');
	if (server_nonce == NULL)
		goto failed;

	if (strlen(server_nonce) < strlen(scram_state->client_nonce) ||
	    memcmp(server_nonce, scram_state->client_nonce, strlen(scram_state->client_nonce)) != 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "invalid SCRAM response (nonce mismatch)");
		goto failed;
	}

	encoded_salt = read_attr_value(&input, 's');
	if (encoded_salt == NULL)
		goto failed;
	saltlen = pg_b64_dec_len(strlen(encoded_salt));
	salt = malloc(saltlen);
	if (salt == NULL)
		goto failed;
	saltlen = pg_b64_decode(encoded_salt,
				strlen(encoded_salt),
				(uint8_t *)salt, saltlen);
	if (saltlen < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (invalid salt)");
		goto failed;
	}

	iterations_str = read_attr_value(&input, 'i');
	if (iterations_str == NULL)
		goto failed;

	iterations = strtol(iterations_str, &endptr, 10);
	if (*endptr != '\0' || iterations < 1) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (invalid iteration count)");
		goto failed;
	}

	if (*input != '\0') {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (garbage at end of server-first-message)");
		goto failed;
	}

	*server_nonce_p = server_nonce;
	*salt_p = salt;
	*saltlen_p = saltlen;
	*iterations_p = iterations;
	return true;
failed:
	free(salt);
	return false;
}

bool read_server_final_message(char *input, char *ServerSignature)
{
	char *encoded_server_signature;
	uint8_t *decoded_server_signature = NULL;
	int server_signature_len;

	if (*input == 'e') {
		char *errmsg = read_attr_value(&input, 'e');
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "error received from server in SCRAM exchange: %s",
			   errmsg);
		goto failed;
	}

	encoded_server_signature = read_attr_value(&input, 'v');
	if (encoded_server_signature == NULL)
		goto failed;

	if (*input != '\0')
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (garbage at end of server-final-message)");

	server_signature_len = pg_b64_dec_len(strlen(encoded_server_signature));
	decoded_server_signature = malloc(server_signature_len);
	if (!decoded_server_signature)
		goto failed;

	server_signature_len = pg_b64_decode(encoded_server_signature,
					     strlen(encoded_server_signature),
					     decoded_server_signature,
					     server_signature_len);
	if (server_signature_len != SCRAM_KEY_LEN) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (malformed server signature)");
		goto failed;
	}
	memcpy(ServerSignature, decoded_server_signature, SCRAM_KEY_LEN);

	free(decoded_server_signature);
	return true;
failed:
	free(decoded_server_signature);
	return false;
}

static bool calculate_client_proof(ScramState *scram_state,
				   const PgCredentials *credentials,
				   const char *salt,
				   int saltlen,
				   int iterations,
				   const char *client_final_message_without_proof,
				   uint8_t *result)
{
	pg_saslprep_rc rc;
	char *prep_password = NULL;
	uint8_t StoredKey[SCRAM_KEY_LEN];
	uint8_t ClientKey[SCRAM_KEY_LEN];
	uint8_t ClientSignature[SCRAM_KEY_LEN];
	const char* errstr = NULL;
	scram_fast_hmac_ctx* ctx = scram_fast_hmac_create();

	assert(scram_state->SaltedPassword == NULL);

	if (credentials->has_scram_keys) {
		memcpy(ClientKey, credentials->scram_ClientKey, SCRAM_KEY_LEN);
	} else {
		rc = pg_saslprep(credentials->passwd, &prep_password);
		if (rc == SASLPREP_OOM) {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "pg_saslprep out of memory");
			goto failed;
		}
		if (rc != SASLPREP_SUCCESS) {
			prep_password = strdup(credentials->passwd);
			if (!prep_password)
				goto failed;
		}

		scram_state->SaltedPassword = malloc(SCRAM_KEY_LEN);
		if (scram_state->SaltedPassword == NULL)
			goto failed;

		if (scram_fast_SaltedPassword(prep_password, salt, saltlen, iterations, 
								 scram_state->SaltedPassword, 
								 &errstr) < 0 ||
			scram_fast_ClientKey(scram_state->SaltedPassword, ClientKey, 
						    &errstr) < 0) {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not compute client key: %s", (const char*) errstr);
			goto failed;
		}
	}

	/* Hash it one more time, and compare with StoredKey */
	if (scram_fast_H(ClientKey, SCRAM_KEY_LEN,
		StoredKey, &errstr) < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not hash stored key: %s", (const char*) errstr);
		goto failed;
	}
	/*
	 * Calculate ClientSignature.  Note that we don't log directly a failure
	 * here even when processing the calculations as this could involve a mock
	 * authentication.
	 */
	if (scram_fast_hmac_init(ctx, StoredKey, SCRAM_KEY_LEN) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)scram_state->client_first_message_bare,
			strlen(scram_state->client_first_message_bare)) < 0 ||
		scram_fast_hmac_update(ctx, (uint8*)",", 1) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)scram_state->server_first_message,
			strlen(scram_state->server_first_message)) < 0 ||
		scram_fast_hmac_update(ctx, (uint8*)",", 1) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)scram_state->client_final_message_without_proof,
			strlen(scram_state->client_final_message_without_proof)) < 0 ||
		scram_fast_hmac_final(ctx, ClientSignature, SCRAM_KEY_LEN) < 0)
	{
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not calculate client signature: %s", scram_fast_hmac_error(ctx));
		goto failed;
	}

	for (int i = 0; i < SCRAM_KEY_LEN; i++)
		result[i] = ClientKey[i] ^ ClientSignature[i];

	scram_fast_hmac_free(ctx);
	free(prep_password);
	return true;
failed:
	scram_fast_hmac_free(ctx);
	free(prep_password);
	free(scram_state->SaltedPassword);
	scram_state->SaltedPassword = NULL;
	return false;
}

bool verify_server_signature(ScramState *scram_state, const PgCredentials *credentials, const char *ServerSignature)
{
	uint8_t expected_ServerSignature[SCRAM_KEY_LEN];
	uint8_t ServerKey[SCRAM_KEY_LEN];
	const char* errstr = NULL;
	scram_fast_hmac_ctx* ctx = scram_fast_hmac_create();

	if (credentials->has_scram_keys)
		memcpy(ServerKey, credentials->scram_ServerKey, SCRAM_KEY_LEN);
	else {
		if (scram_fast_ServerKey(scram_state->SaltedPassword, ServerKey, &errstr) < 0) {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not compute server key: %s", (const char*) errstr);
			goto failed;
		}
	}

	/* calculate ServerSignature */
	if (scram_fast_hmac_init(ctx, ServerKey, SCRAM_KEY_LEN) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)scram_state->client_first_message_bare,
			strlen(scram_state->client_first_message_bare)) < 0 ||
		scram_fast_hmac_update(ctx, (uint8*)",", 1) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)scram_state->server_first_message,
			strlen(scram_state->server_first_message)) < 0 ||
		scram_fast_hmac_update(ctx, (uint8*)",", 1) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)scram_state->client_final_message_without_proof,
			strlen(scram_state->client_final_message_without_proof)) < 0 ||
		scram_fast_hmac_final(ctx, expected_ServerSignature, SCRAM_KEY_LEN) < 0)
	{
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not calculate server signature: %s", scram_fast_hmac_error(ctx));
		goto failed;
	}

	scram_fast_hmac_free(ctx);
	return (CRYPTO_memcmp(expected_ServerSignature, ServerSignature, SCRAM_KEY_LEN) == 0);

failed:
	scram_fast_hmac_free(ctx);
	return false;
}


/*
 * Functions for communicating as a server to the client
 */

bool read_client_first_message(char *input,
			       char *cbind_flag_p,
			       char **client_first_message_bare_p,
			       char **client_nonce_p,
			       bool cbind_offered,
			       bool cbind_selected)
{
	char *client_first_message_bare = NULL;
	char *client_nonce = NULL;
	char *client_nonce_copy = NULL;
	char *cbind_type;

	/*
	 * gs2 flag rules, as in PostgreSQL's auth-scram.c. cbind_offered: the server
	 * listed SCRAM-SHA-256-PLUS. cbind_selected: the client picked it.
	 */
	*cbind_flag_p = *input;
	switch (*input) {
	case 'n':
	case 'y':
		if (cbind_selected) {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (The client selected SCRAM-SHA-256-PLUS, but the SCRAM message does not include channel binding data.)");
			goto failed;
		}
		/*
		 * 'y' says the client supports channel binding but thinks the server
		 * does not. If the server offered it, someone removed it on the way.
		 */
		if (*input == 'y' && cbind_offered) {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "SCRAM channel binding negotiation error (The client supports SCRAM channel binding but thinks the server does not. However, this server does support channel binding.)");
			goto failed;
		}
		input++;
		if (*input != ',') {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (comma expected, but found character \"%s\")",
				   sanitize_char(*input));
			goto failed;
		}
		input++;
		break;
	case 'p':
		if (!cbind_selected) {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (The client selected SCRAM-SHA-256 without channel binding, but the SCRAM message includes channel binding data.)");
			goto failed;
		}
		/* read_attr_value also consumes the ',' that ends "p=<type>". */
		cbind_type = read_attr_value(&input, 'p');
		if (cbind_type == NULL)
			goto failed;
		if (strcmp(cbind_type, "tls-server-end-point") != 0) {
			/* The type is client text and this message reaches the log: do not echo it. */
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "unsupported SCRAM channel-binding type");
			goto failed;
		}
		break;
	default:
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (unexpected channel-binding flag \"%s\")",
			   sanitize_char(*input));
		goto failed;
	}

	if (*input == 'a') {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "client uses authorization identity, but it is not supported");
		goto failed;
	}
	if (*input != ',') {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (unexpected attribute \"%s\" in client-first-message)",
			   sanitize_char(*input));
		goto failed;
	}
	input++;

	client_first_message_bare = strdup(input);
	if (client_first_message_bare == NULL)
		goto failed;

	if (*input == 'm') {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "client requires an unsupported SCRAM extension");
		goto failed;
	}

	/* read and ignore user name */
	read_attr_value(&input, 'n');

	client_nonce = read_attr_value(&input, 'r');
	if (client_nonce == NULL)
		goto failed;
	if (!is_scram_printable(client_nonce)) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "non-printable characters in SCRAM nonce");
		goto failed;
	}
	client_nonce_copy = strdup(client_nonce);
	if (client_nonce_copy == NULL)
		goto failed;

	/*
	 * There can be any number of optional extensions after this.  We don't
	 * support any extensions, so ignore them.
	 */
	while (*input != '\0') {
		if (!read_any_attr(&input, NULL))
			goto failed;
	}

	*client_first_message_bare_p = client_first_message_bare;
	*client_nonce_p = client_nonce_copy;
	return true;
failed:
	free(client_first_message_bare);
	free(client_nonce_copy);
	return false;
}

bool read_client_final_message(ScramState* scram_state, const uint8_t *raw_input, char *input,
			       const char **client_final_nonce_p,
			       char **proof_p)
{
	const char *input_start = input;
	char attr;
	char *channel_binding;
	char *client_final_nonce;
	char *proof_start;
	char *value;
	char *encoded_proof;
	char *proof = NULL;
	int prooflen;

	/*
	 * Read channel-binding. With flag 'p' (SCRAM-SHA-256-PLUS) it must be
	 * base64("p=tls-server-end-point,," || hash of our certificate), the
	 * binding input the caller installed with scram_state_set_cbind_input().
	 * A mismatch means the client saw a different certificate: a man in the
	 * middle. Without binding it must be "biws" ("n,,") or "eSws" ("y,,"),
	 * matching the flag the client sent in client-first.
	 */
	channel_binding = read_attr_value(&input, 'c');
	if (channel_binding == NULL)
		goto failed;
	if (scram_state->cbind_flag == 'p') {
		/* Same sizing as build_client_final_message: 88-byte input, 120 chars. */
		char expected[128];
		int blen;

		if (scram_state->client_cbind_input == NULL) {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "SCRAM channel binding check failed");
			goto failed;
		}
		blen = pg_b64_encode(scram_state->client_cbind_input,
				     scram_state->client_cbind_input_len,
				     expected, sizeof(expected));
		if (blen < 0 || (size_t)blen >= sizeof(expected)) {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not encode channel binding data");
			goto failed;
		}
		expected[blen] = '\0';
		if (strcmp(channel_binding, expected) != 0) {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "SCRAM channel binding check failed");
			goto failed;
		}
	} else if (!(strcmp(channel_binding, "biws") == 0 && scram_state->cbind_flag == 'n') &&
	    !(strcmp(channel_binding, "eSws") == 0 && scram_state->cbind_flag == 'y')) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "unexpected SCRAM channel-binding attribute in client-final-message");
		goto failed;
	}

	client_final_nonce = read_attr_value(&input, 'r');
	if (client_final_nonce == NULL)
		goto failed;

	/* ignore optional extensions */
	do {
		proof_start = input - 1;
		value = read_any_attr(&input, &attr);
	} while (value && attr != 'p');

	if (!value) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not read proof");
		goto failed;
	}

	encoded_proof = value;

	prooflen = pg_b64_dec_len(strlen(encoded_proof));
	proof = malloc(prooflen);
	if (proof == NULL) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not decode proof");
		goto failed;
	}
	prooflen = pg_b64_decode(encoded_proof,
				 strlen(encoded_proof),
				 (uint8_t *)proof, prooflen);
	if (prooflen != SCRAM_KEY_LEN) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (malformed proof in client-final-message)");
		goto failed;
	}

	if (*input != '\0') {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "malformed SCRAM message (garbage at the end of client-final-message)");
		goto failed;
	}

	scram_state->client_final_message_without_proof = malloc(proof_start - input_start + 1);
	if (!scram_state->client_final_message_without_proof)
		goto failed;
	memcpy(scram_state->client_final_message_without_proof, raw_input, proof_start - input_start);
	scram_state->client_final_message_without_proof[proof_start - input_start] = '\0';

	*client_final_nonce_p = client_final_nonce;
	*proof_p = proof;
	return true;
failed:
	free(proof);
	return false;
}

/*
 * For doing SCRAM with a password stored in plain text, build a SCRAM
 * secret on the fly.
 */
static bool build_adhoc_scram_secret(const char *plain_password, ScramState *scram_state)
{
	const char *password = NULL;
	char *prep_password = NULL;
	pg_saslprep_rc rc;
	uint8_t saltbuf[SCRAM_DEFAULT_SALT_LEN];
	int encoded_len;
	uint8_t salted_password[SCRAM_KEY_LEN];
	const char* errstr = NULL;

	assert(scram_state->salt == NULL);

	rc = pg_saslprep(plain_password, &prep_password);
	if (rc == SASLPREP_OOM) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "pg_saslprep out of memory");
		goto failed;
	}
	else if (rc == SASLPREP_SUCCESS)
		password = prep_password;
	else
		password = plain_password;

	if (get_random_bytes(saltbuf, sizeof(saltbuf)) < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not generate random nonce");
		goto failed;
	}

	scram_state->adhoc = true;
	scram_state->iterations = SCRAM_DEFAULT_ITERATIONS;

	encoded_len = pg_b64_enc_len(sizeof(saltbuf));
	scram_state->salt = malloc(encoded_len + 1);
	if (!scram_state->salt)
		goto failed;
	encoded_len = pg_b64_encode(saltbuf, sizeof(saltbuf), scram_state->salt, encoded_len);
	if (encoded_len < 0)
		goto failed;
	scram_state->salt[encoded_len] = '\0';

	/* Calculate StoredKey and ServerKey */
	if (scram_fast_SaltedPassword(password, saltbuf, sizeof(saltbuf),
			     scram_state->iterations,
			     salted_password, &errstr) < 0 ||
		scram_fast_ClientKey(salted_password, scram_state->StoredKey, &errstr) < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not compute server key: %s", (const char*) errstr);
		goto failed;
	}

	if (scram_fast_H(scram_state->StoredKey, SCRAM_KEY_LEN, scram_state->StoredKey, &errstr) < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not hash stored key: %s", (const char*) errstr);
		goto failed;
	}

	if (scram_fast_ServerKey(salted_password, scram_state->ServerKey, &errstr) < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not calculate server key: %s", (const char*) errstr);
		goto failed;
	}

	free(prep_password);
	return true;
failed:
	free(prep_password);
	free(scram_state->salt);
	scram_state->salt = NULL;
	return false;
}

/*
 * Deterministically generate salt for mock authentication, using a
 * SHA256 hash based on the username and an instance-level secret key.
 * Target buffer needs to be of size SCRAM_DEFAULT_SALT_LEN.
 */
static void scram_mock_salt(const char *username, uint8_t *saltbuf)
{
	static uint8_t mock_auth_nonce[32];
	static bool mock_auth_nonce_initialized = false;
	pg_cryptohash_ctx* ctx = NULL;
	uint8_t sha_digest[PG_SHA256_DIGEST_LENGTH];

	/*
	 * Generating salt using a SHA256 hash works as long as the
	 * required salt length is not larger than the SHA256 digest
	 * length.
	 */
	static_assert(PG_SHA256_DIGEST_LENGTH >= SCRAM_DEFAULT_SALT_LEN,
		      "salt length greater than SHA256 digest length");

	if (!mock_auth_nonce_initialized) {
		if (get_random_bytes(mock_auth_nonce, sizeof(mock_auth_nonce)) < 0) {
			snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not generate random nonce");
			goto failed;
		}
		mock_auth_nonce_initialized = true;
	}

	ctx = pg_cryptohash_create(PG_SHA256);
	if (pg_cryptohash_init(ctx) < 0 ||
		pg_cryptohash_update(ctx, (uint8*)username, strlen(username)) < 0 ||
		pg_cryptohash_update(ctx, (uint8*)mock_auth_nonce, sizeof(mock_auth_nonce)) < 0 ||
		pg_cryptohash_final(ctx, sha_digest, PG_SHA256_DIGEST_LENGTH) < 0)
	{
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not calculate hash");
		goto failed;
	}

	pg_cryptohash_free(ctx);
	memcpy(saltbuf, sha_digest, SCRAM_DEFAULT_SALT_LEN);
	return;

failed:
	pg_cryptohash_free(ctx);
	saltbuf[0] = '\0';
}

static bool build_mock_scram_secret(const char *username, ScramState *scram_state)
{
	uint8_t saltbuf[SCRAM_DEFAULT_SALT_LEN];
	int encoded_len;

	assert(scram_state->salt == NULL);

	scram_state->iterations = SCRAM_DEFAULT_ITERATIONS;

	scram_mock_salt(username, saltbuf);
	encoded_len = pg_b64_enc_len(sizeof(saltbuf));
	scram_state->salt = malloc(encoded_len + 1);
	if (!scram_state->salt)
		goto failed;
	encoded_len = pg_b64_encode(saltbuf, sizeof(saltbuf), scram_state->salt, encoded_len);
	if (encoded_len < 0)
		goto failed;
	scram_state->salt[encoded_len] = '\0';

	return true;
failed:
	free(scram_state->salt);
	scram_state->salt = NULL;
	return false;
}

char *build_server_first_message(ScramState *scram_state, const char *username, const char *stored_secret)
{
	uint8_t raw_nonce[SCRAM_RAW_NONCE_LEN + 1];
	int encoded_len;
	size_t len;
	char *result;

	assert(scram_state->server_nonce == NULL);
	assert(scram_state->server_first_message == NULL);

	if (!stored_secret) {
		if (!build_mock_scram_secret(username, scram_state))
			goto failed;
	} else {
		switch (get_password_type(stored_secret)) {
		case PASSWORD_TYPE_SCRAM_SHA_256:
			if (!parse_scram_secret(stored_secret,
						&scram_state->iterations,
						&scram_state->salt,
						scram_state->StoredKey,
						scram_state->ServerKey))
				goto failed;
			break;
		case PASSWORD_TYPE_PLAINTEXT:
			{
				const char *cached = scram_cache_lookup(stored_secret);
				if (cached) {
					/* Reuse cached SCRAM verifier — no PBKDF2 */
					if (!parse_scram_secret(cached,
								&scram_state->iterations,
								&scram_state->salt,
								scram_state->StoredKey,
								scram_state->ServerKey))
						goto failed;
				} else {
					if (!build_adhoc_scram_secret(stored_secret, scram_state))
						goto failed;
					/* Cache the generated verifier for next time */
					char *verifier = build_scram_verifier(scram_state);
					if (verifier) {
						scram_cache_store(stored_secret, verifier);
						free(verifier);
					}
				}
			}
			break;
		default:
			/* shouldn't get here */
			goto failed;
		}
	}

	if (get_random_bytes(raw_nonce, SCRAM_RAW_NONCE_LEN) < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not generate random nonce");
		goto failed;
	}

	encoded_len = pg_b64_enc_len(SCRAM_RAW_NONCE_LEN);
	scram_state->server_nonce = malloc(encoded_len + 1);
	if (scram_state->server_nonce == NULL)
		goto failed;
	encoded_len = pg_b64_encode(raw_nonce, SCRAM_RAW_NONCE_LEN, scram_state->server_nonce, encoded_len);
	if (encoded_len < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not encode random nonce");
		goto failed;
	}
	scram_state->server_nonce[encoded_len] = '\0';

	len = (2
	       + strlen(scram_state->client_nonce)
	       + strlen(scram_state->server_nonce)
	       + 3
	       + strlen(scram_state->salt)
	       + 3 + 10 + 1);
	result = malloc(len);
	if (!result)
		goto failed;
	snprintf(result, len,
		 "r=%s%s,s=%s,i=%u",
		 scram_state->client_nonce,
		 scram_state->server_nonce,
		 scram_state->salt,
		 scram_state->iterations);

	scram_state->server_first_message = result;

	return result;
failed:
	free(scram_state->server_nonce);
	free(scram_state->server_first_message);
	return NULL;
}

static char *compute_server_signature(ScramState *state)
{
	uint8_t ServerSignature[SCRAM_KEY_LEN];
	char *server_signature_base64 = NULL;
	int siglen;
	scram_fast_hmac_ctx* ctx = scram_fast_hmac_create();

	/* calculate ServerSignature */
	if (scram_fast_hmac_init(ctx, state->ServerKey, SCRAM_KEY_LEN) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)state->client_first_message_bare,
			strlen(state->client_first_message_bare)) < 0 ||
		scram_fast_hmac_update(ctx, (uint8*)",", 1) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)state->server_first_message,
			strlen(state->server_first_message)) < 0 ||
		scram_fast_hmac_update(ctx, (uint8*)",", 1) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)state->client_final_message_without_proof,
			strlen(state->client_final_message_without_proof)) < 0 ||
		scram_fast_hmac_final(ctx, ServerSignature, SCRAM_KEY_LEN) < 0)
	{
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not calculate server signature: %s", scram_fast_hmac_error(ctx));
		goto failed;
	}

	siglen = pg_b64_enc_len(SCRAM_KEY_LEN);
	server_signature_base64 = malloc(siglen + 1);
	if (!server_signature_base64)
		goto failed;
	siglen = pg_b64_encode(ServerSignature,
			       SCRAM_KEY_LEN, server_signature_base64, siglen);
	if (siglen < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not encode server signature");
		goto failed;
	}
	server_signature_base64[siglen] = '\0';
	scram_fast_hmac_free(ctx);
	return server_signature_base64;

failed:
	free(server_signature_base64);
	scram_fast_hmac_free(ctx);
	return NULL;
}

char *build_server_final_message(ScramState *scram_state)
{
	char *server_signature = NULL;
	char *result = NULL;
	size_t len;

	server_signature = compute_server_signature(scram_state);
	if (!server_signature)
		goto failed;

	len = 2 + strlen(server_signature) + 1;

	/*
	 * Avoid compiler warning at snprintf() below because len
	 * could in theory overflow snprintf() result.  If this
	 * happened in practice, it would surely be some crazy
	 * corruption, so treat it as an error.
	 */
	if (len >= INT_MAX)
		goto failed;

	result = malloc(len);
	if (!result) 
		goto failed;
	snprintf(result, len, "v=%s", server_signature);
	free(server_signature);
	return result;

failed:
	free(server_signature);
	return NULL;
}

bool verify_final_nonce(const ScramState *scram_state, const char *client_final_nonce)
{
	const size_t client_nonce_len = strlen(scram_state->client_nonce);
	const size_t server_nonce_len = strlen(scram_state->server_nonce);
	const size_t final_nonce_len = strlen(client_final_nonce);

	if (final_nonce_len != client_nonce_len + server_nonce_len)
		return false;
	if (memcmp(client_final_nonce, scram_state->client_nonce, client_nonce_len) != 0)
		return false;
	if (memcmp(client_final_nonce + client_nonce_len, scram_state->server_nonce, server_nonce_len) != 0)
		return false;

	return true;
}

bool verify_client_proof(ScramState *state, const char *ClientProof)
{
	uint8_t ClientSignature[SCRAM_KEY_LEN];
	uint8_t client_StoredKey[SCRAM_KEY_LEN];
	scram_fast_hmac_ctx* ctx = scram_fast_hmac_create();
	int i;
	const char* errstr = NULL;

	/*
	 * Calculate ClientSignature.  Note that we don't log directly a failure
	 * here even when processing the calculations as this could involve a mock
	 * authentication.
	 */
	if (scram_fast_hmac_init(ctx, state->StoredKey, SCRAM_KEY_LEN) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)state->client_first_message_bare,
			strlen(state->client_first_message_bare)) < 0 ||
		scram_fast_hmac_update(ctx, (uint8*)",", 1) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)state->server_first_message,
			strlen(state->server_first_message)) < 0 ||
		scram_fast_hmac_update(ctx, (uint8*)",", 1) < 0 ||
		scram_fast_hmac_update(ctx,
			(uint8*)state->client_final_message_without_proof,
			strlen(state->client_final_message_without_proof)) < 0 ||
		scram_fast_hmac_final(ctx, ClientSignature, SCRAM_KEY_LEN) < 0)
	{
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not calculate client signature: %s", scram_fast_hmac_error(ctx));
		goto failed;
	}

	/* Extract the ClientKey that the client calculated from the proof */
	for (i = 0; i < SCRAM_KEY_LEN; i++)
		state->ClientKey[i] = ClientProof[i] ^ ClientSignature[i];

	/* Hash it one more time, and compare with StoredKey */
	if (scram_fast_H(state->ClientKey, SCRAM_KEY_LEN, client_StoredKey, &errstr) < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not hash stored key: %s", (const char*) errstr);
		goto failed;
	}

	scram_fast_hmac_free(ctx);
	return (CRYPTO_memcmp(client_StoredKey, state->StoredKey, SCRAM_KEY_LEN) == 0);
	
failed:
	scram_fast_hmac_free(ctx);
	return false;
}

/*
 * Verify a plaintext password against a SCRAM secret.  This is used when
 * performing plaintext password authentication for a user that has a SCRAM
 * secret stored in pg_authid.
 */
bool scram_verify_plain_password(const char *username, const char *password,
				 const char *secret)
{
	char *encoded_salt = NULL;
	char *salt = NULL;
	int saltlen;
	int iterations;
	uint8_t salted_password[SCRAM_KEY_LEN];
	uint8_t stored_key[SCRAM_KEY_LEN];
	uint8_t server_key[SCRAM_KEY_LEN];
	uint8_t computed_key[SCRAM_KEY_LEN];
	char *prep_password = NULL;
	const char* errstr = NULL;
	pg_saslprep_rc rc;

	if (!parse_scram_secret(secret, &iterations, &encoded_salt,
				stored_key, server_key)) {
		/* The password looked like a SCRAM secret, but could not be parsed. */
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "invalid SCRAM secret for user \"%s\"", username);
		goto failed;
	}
	saltlen = pg_b64_dec_len(strlen(encoded_salt));
	salt = malloc(saltlen);
	if (!salt) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "memory allocation failed for salt");
		goto failed;
	}
	saltlen = pg_b64_decode(encoded_salt, strlen(encoded_salt), (uint8_t *)salt, saltlen);
	if (saltlen < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "invalid SCRAM secret for user \"%s\"", username);
		goto failed;
	}

	/* Normalize the password */
	rc = pg_saslprep(password, &prep_password);
	if (rc == SASLPREP_OOM) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "pg_saslprep out of memory");
		goto failed;
	}
	if (rc == SASLPREP_SUCCESS)
		password = prep_password;

	/* Compute Server Key based on the user-supplied plaintext password */
	if (scram_fast_SaltedPassword(password, salt, saltlen, iterations, salted_password, &errstr) < 0 ||
		scram_fast_ServerKey(salted_password, computed_key, &errstr) < 0) {
		snprintf(errorBuffer, MAX_ERROR_LENGTH, "could not compute server key: %s", (const char*) errstr);
		goto failed;
	}

	/*
	 * Compare the secret's Server Key with the one computed from the
	 * user-supplied password.
	 */
	free(encoded_salt);
	free(salt);
	free(prep_password);
	return (CRYPTO_memcmp(computed_key, server_key, SCRAM_KEY_LEN) == 0);

failed:
	free(encoded_salt);
	free(salt);
	free(prep_password);
	return false;
}

/*
 * Set the channel-binding input that will be used by build_client_first_message
 * (gs2 header selection) and build_client_final_message (c= field composition).
 * cbind_input must be the full "gs2-header || cbind-data" blob, e.g.
 * "p=tls-server-end-point,," || digest. Passing NULL/0 reverts to plain SCRAM
 * (the existing gs2 header "n,," / c="biws" path) and frees any prior input.
 * The state owns a private copy allocated with malloc; the caller may free its
 * own buffer after the call returns.
 */
void scram_state_set_cbind_input(ScramState *state,
				 const char *cbind_input, int cbind_input_len)
{
	if (state == NULL) return;
	free(state->client_cbind_input);
	state->client_cbind_input = NULL;
	state->client_cbind_input_len = 0;
	state->cbind_flag = 'n';
	if (cbind_input == NULL || cbind_input_len <= 0) return;
	state->client_cbind_input = (char *)malloc((size_t)cbind_input_len + 1);
	if (state->client_cbind_input == NULL) return;
	memcpy(state->client_cbind_input, cbind_input, (size_t)cbind_input_len);
	state->client_cbind_input[cbind_input_len] = '\0';
	state->client_cbind_input_len = cbind_input_len;
	state->cbind_flag = 'p';
}
