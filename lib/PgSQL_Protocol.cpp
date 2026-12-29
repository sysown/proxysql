
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <limits>
#include <locale>
#include <array>
#include "proxysql.h"
#include "cpp.h"
#include "gen_utils.h"
#include "PgSQL_Authentication.h"
#include "PgSQL_Data_Stream.h"
#include "PgSQL_Protocol.h"
#include "PgSQL_PreparedStatement.h"
#include "PgSQL_Backend_Protocol.h" // pg_tls_cert_end_point, cbind input builder (SCRAM-SHA-256-PLUS)
extern "C" {
#include "usual/time.h"
}
//#include "usual/time.c"
extern PgSQL_Threads_Handler* GloPTH;
extern PgSQL_Authentication* GloPgAuth;

/*
 * PgSQL type OIDs for result sets
 */
#define BYTEAOID 17
#define INT8OID 20
#define INT4OID 23
#define TEXTOID 25
#define NUMERICOID 1700

static char *encode_bytea(const uint8_t *data, int length) {
	if (length < 0 || (data == nullptr && length != 0)) {
		return nullptr;
	}

	const size_t byte_len = static_cast<size_t>(length);
	const size_t max_byte_len = (std::numeric_limits<size_t>::max() - 3) / 2;
	if (byte_len > max_byte_len) {
		return nullptr;
	}

	const size_t required = 2 + byte_len * 2 + 1;
	char *encoded = (char *)l_alloc(required);
	if (encoded == nullptr) {
		return nullptr;
	}
	encoded[0] = '\\';
	encoded[1] = 'x';
	encoded[2] = '\0';
	for (size_t i = 0; i < byte_len; ++i) {
		snprintf(encoded + 2 + i * 2, 3, "%02x", data[i]);
	}
	return encoded;
}


void PG_pkt::make_space(unsigned int len) {
	if (ownership == false)  return;

	if ((size + len) <= capacity) {
		return;
	} else {
		capacity = l_near_pow_2(size + len);
		ptr = (char *)realloc(ptr, capacity);
	}
}

void PG_pkt::put_char(char val) {
	make_space(sizeof(char));
	ptr[size++] = val;
}

void PG_pkt::put_uint16(uint16_t val) {
	make_space(4);
	ptr[size++] = (val >> 8) & 255;
	ptr[size++] = val & 255;
}

void PG_pkt::put_uint32(uint32_t val) {
	make_space(4);
	ptr[size++] = (val >> 24) & 255;
	ptr[size++] = (val >> 16) & 255;
	ptr[size++] = (val >> 8) & 255;
	ptr[size++] = val & 255;
}

void PG_pkt::put_uint64(uint64_t val) {
	put_uint32(val >> 32);
	put_uint32((uint32_t)val);
}

void PG_pkt::put_bytes(const void *data, int len) {
	make_space(len);
	memcpy(ptr + size, data, len);
	size += len;
}

void PG_pkt::put_string(const char *str) {
	int len = strlen(str);
	put_bytes(str, len + 1);
}


void PG_pkt::start_packet(int type) {
	assert(type < 256);
	put_char(type);
	put_uint32(0); // this is a space reserved for the packet length
}

void PG_pkt::finish_packet() {
	uint8_t* pos = NULL;
	unsigned len = 0;

	if (multiple_pkt_mode == false) {
		pos = (uint8_t*)ptr + 1; // the first byte after the packet type
		len = size - 1; // the length of the packet minus the packet type byte
	} else {

		if (pkt_offset.empty() == false) {
			const unsigned int offset = pkt_offset.back();
			pos = (uint8_t*)ptr + offset + 1;
			len = (size - offset) - 1;
		}
	}

	*pos++ = (len >> 24) & 255;
	*pos++ = (len >> 16) & 255;
	*pos++ = (len >> 8) & 255;
	*pos++ = len & 255;
}

void PG_pkt::write_generic(int type, const char *pktdesc, ...) {
	va_list ap;
	const char *adesc = pktdesc;

	if (multiple_pkt_mode)
		pkt_offset.push_back(size);

	start_packet(type);
	va_start(ap, pktdesc);
	while (*adesc) {
		switch (*adesc) {
			case 'c': // char/byte
				put_char(va_arg(ap, int));
				break;
			case 'h': // uint16
				put_uint16(va_arg(ap, int));
				break;
			case 'i': // uint32
				put_uint32(va_arg(ap, int));
				break;
			case 'q': // uint64
				put_uint64(va_arg(ap, uint64_t));
				break;
			case 's': // Cstring
				put_string(va_arg(ap, char *));
				break;
			case 'b': // bytes
				{
					uint8_t *bin = va_arg(ap, uint8_t *);
					int len = va_arg(ap, int);
					put_bytes(bin, len);
				}
				break;
			default:
				assert(0);
				break;
		}
		adesc++;
	}
	va_end(ap);

	finish_packet();
}

void PG_pkt::write_RowDescription(const char *tupdesc, ...) {
	va_list ap;
	int ncol = strlen(tupdesc);

	start_packet('T');

	put_uint16(ncol);

	va_start(ap, tupdesc);
	for (int i = 0; i < ncol; i++) {
		char * name = va_arg(ap, char *);

		/* Fields: name, reloid, colnr, oid, typsize, typmod, fmt */
		put_string(name);
		put_uint32(0);
		put_uint16(0);
		const char c = tupdesc[i];
		switch (c) {
			case 's':
				put_uint32(TEXTOID);
				put_uint16(-1);
				break;
			case 'b':
				put_uint32(BYTEAOID);
				put_uint16(-1);
				break;
			case 'i':
				put_uint32(INT4OID);
				put_uint16(4);
				break;
			case 'q':
				put_uint32(INT8OID);
				put_uint16(8);
				break;
			case 'N':
				put_uint32(NUMERICOID);
				put_uint16(-1);
				break;
			case 'T':
				put_uint32(TEXTOID);
				put_uint16(-1);
				break;
			default:
				assert(0);
				break;
		}
		put_uint32(-1);
		put_uint16(0);
	}
	va_end(ap);

	/* set correct length */
	finish_packet();
}

void SQLite3_to_Postgres(PtrSizeArray *psa, SQLite3_result *result, char *error, int affected_rows, const char *query_type, bool send_ready_for_query,
	char txn_state, bool send_row_description) {
	assert(psa != NULL);
	const char *query = query_type ? query_type : "";
	const size_t command_len = strcspn(query, " \t\r\n");
	std::string buf(query, command_len);
	for (char& c : buf) {
		c = std::toupper(c, std::locale::classic());
	}
	if (result) {
		int ncol = result->columns;
		PG_pkt pkt(64);
		if (send_row_description) {
			pkt.start_packet('T');
			pkt.put_uint16(ncol);
			for (int i=0; i < ncol ; i++) {
				char *name = result->column_definition[i]->name;
				pkt.put_string(name);
				pkt.put_uint32(0);
				pkt.put_uint16(0);
				pkt.put_uint32(TEXTOID); // we add all columns as TEXT
				pkt.put_uint16(-1);
				pkt.put_uint32(-1);
				pkt.put_uint16(0);
			}
			pkt.finish_packet();
			pkt.to_PtrSizeArray(psa);
		}
		for (int r=0; r<result->rows_count; r++) {
			//PG_pkt pkt(128);
			pkt.start_packet('D');
			pkt.put_uint16(ncol);
			for (int i=0; i < ncol; i++) {
				const char *val = result->rows[r]->fields[i];
				if (val != NULL) {
					int len = result->rows[r]->sizes[i];
					pkt.put_uint32(len);
					pkt.put_bytes(val, len);
				} else {
					pkt.put_uint32(-1); // NULL
				}
			}
			pkt.finish_packet();
			pkt.to_PtrSizeArray(psa);
		}

		if (buf == "SELECT") {
			const std::string completion_tag = buf + " " + std::to_string(result->rows_count);
			pkt.write_generic('C', "s", completion_tag.c_str());
		} else {
			pkt.write_CommandComplete(buf.c_str());
		}
		pkt.to_PtrSizeArray(psa);
		if (send_ready_for_query) pkt.write_ReadyForQuery(txn_state);
		pkt.to_PtrSizeArray(psa);
	} else { // no resultset
		PG_pkt pkt(64);
		if (error) {
			// there was an error
			pkt.write_generic('E', "cscscsc",
				'S', "ERROR",
				'C', "28000",
				'M', error, 0);
/*
			if (strcmp(error,(char *)"database is locked")==0) {
				pkt.write_generic('E',
				myprot->generate_pkt_ERR(true,NULL,NULL,sid,1205,(char *)"HY000",error);
			} else {
				myprot->generate_pkt_ERR(true,NULL,NULL,sid,1045,(char *)"28000",error);
			}
*/
			// see https://www.postgresql.org/docs/current/protocol-message-formats.html
		} else {
			if (buf == "INSERT") {
				const std::string completion_tag = buf + " 0 " + std::to_string(affected_rows);
				pkt.write_generic('C', "s", completion_tag.c_str());
			} else if (buf == "UPDATE" || buf == "DELETE") {
				const std::string completion_tag = buf + " " + std::to_string(affected_rows);
				pkt.write_generic('C', "s", completion_tag.c_str());
			} else {
				pkt.write_CommandComplete(buf.c_str());
			}
		}
		pkt.to_PtrSizeArray(psa);
		pkt.write_ReadyForQuery(txn_state);
		pkt.to_PtrSizeArray(psa);
	}
}
void PG_pkt::write_DataRow(const char *tupdesc, ...) {
	int ncol = strlen(tupdesc);
	va_list ap;

	start_packet('D');
	put_uint16(ncol);

	va_start(ap, tupdesc);
	for (int i = 0; i < ncol; i++) {
		char tmp[128];
		char *tmp2 = NULL;
		const char *val = NULL;

		if (tupdesc[i] == 'i') {
			snprintf(tmp, sizeof(tmp), "%d", va_arg(ap, int));
			val = tmp;
		} else if (tupdesc[i] == 'q' || tupdesc[i] == 'N') {
			snprintf(tmp, sizeof(tmp), "%" PRIu64, va_arg(ap, uint64_t));
			val = tmp;
		} else if (tupdesc[i] == 's') {
			val = va_arg(ap, char *);
				} else if (tupdesc[i] == 'b') {
					const int blen = va_arg(ap, int);
					const uint8_t *bval = va_arg(ap, uint8_t *);
					tmp2 = encode_bytea(bval, blen);
					val = tmp2;
		} else if (tupdesc[i] == 'T') {
			usec_t time = va_arg(ap, usec_t);
			val = format_time_s(time, tmp, sizeof(tmp));
		} else {
			fprintf(stderr, "bad tupdesc: %s", tupdesc);
			assert(0);
		}

		if (val) {
			int len = strlen(val);
			put_uint32(len);
			put_bytes(val, len);
			if (tmp2 != NULL) {
				l_free(0, tmp2);
				tmp2 = NULL;
			}
		} else {
			/* NULL */
			put_uint32(-1);
		}
	}
	va_end(ap);

	/* set correct length */
	finish_packet();
}

PtrSize_t * PG_pkt::get_PtrSize(unsigned c) {
	PtrSize_t * pkt = (PtrSize_t *)malloc(sizeof(PtrSize_t));
	pkt->ptr = ptr;
	pkt->size = size;
	capacity = l_near_pow_2(c);
	size = 0;
	ptr = (char *)malloc(capacity);
	return pkt;
}

void PG_pkt::to_PtrSizeArray(PtrSizeArray *psa, unsigned c) {
	psa->add(ptr, size);
	size = 0;
	if (c != 0) {
		capacity = l_near_pow_2(c);
		ptr = (char *)malloc(capacity);
	} else {
		capacity = 0;
		ptr = NULL;
	}
}

// Auth-method selection: given the configured minimum-strength floor and the connecting user's
// stored secret type, return the AUTHENTICATION_METHOD to challenge with. A SCRAM verifier always
// uses SCRAM; an md5 hash uses md5 unless the floor demands SCRAM (then *reject=true and the caller
// runs the generic mock-fail); plaintext follows the floor.
int pgsql_reconcile_auth_method(int floor, int stored, bool* reject) {
	*reject = false;
	switch (stored) {
		case PASSWORD_TYPE_SCRAM_SHA_256:               // a SCRAM verifier meets/exceeds any floor
			return (int)AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256;
		case PASSWORD_TYPE_MD5:                          // md5 only; reject if the floor demands SCRAM
			if (floor >= (int)AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256) {
				*reject = true;
				return (int)AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256; // mock under the floor's method
			}
			return (int)AUTHENTICATION_METHOD::MD5_PASSWORD;
		default:                                         // PASSWORD_TYPE_PLAINTEXT — satisfies any floor
			return floor;                                // the floor's own method
	}
}

// SCRAM-SHA-256-PLUS binding data for a client connection: "p=tls-server-end-point,," followed
// by the hash of the certificate ProxySQL presented on THIS connection (not the current SSL_CTX
// one, which PROXYSQL RELOAD TLS may have replaced). Returns the length, or -1 when the
// certificate cannot be hashed; PLUS is then not offered, since the client could never match it.
static int pgsql_frontend_cbind_input(SSL* ssl, unsigned char* out, size_t out_cap) {
	if (ssl == nullptr) return -1;
	unsigned char digest[EVP_MAX_MD_SIZE];
	size_t digest_len = 0;
	if (pg_tls_cert_end_point(SSL_get_certificate(ssl), digest, &digest_len) < 0) return -1;
	return pg_scram_build_cbind_input_tls_server_end_point(digest, digest_len, out, out_cap);
}

bool PgSQL_Protocol::generate_pkt_initial_handshake(bool send, void** _ptr, unsigned int* len, uint32_t* _thread_id, bool deprecate_eof_active) {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Generating handshake pkt\n");

	PG_pkt pgpkt{};

	const int type = 'R';

	uint32_t thread_id = __sync_fetch_and_add(&glovars.thread_id, 1);
	if (thread_id == 0) {
		thread_id = __sync_fetch_and_add(&glovars.thread_id, 1); // again!
	}
	*_thread_id = thread_id;

	// --- Choose the auth method from the connecting user's stored secret.
	// The username is already parsed (process_startup_packet ran first). For a known user, the stored
	// secret's type decides the method (a SCRAM verifier -> SCRAM even under a lower floor; an md5 hash
	// too weak for a SCRAM floor -> still challenged with the floor method, then mocked at response time).
	// For an unknown user we keep the floor's method so the handshake is indistinguishable, and the
	// response handler runs the mock to a generic failure (anti-enumeration).
	int floor = pgsql_thread___authentication_method;
	AUTHENTICATION_METHOD selected = (AUTHENTICATION_METHOD)floor;
	{
		const char* user = (const char*)(*myds)->myconn->conn_params.get_value(PG_USER);
		if (user && *user) {
			bool _ssl = false, _tp = true, _ff = false; int _hg = -1, _mc = 0; void* _sha = NULL; char* _attr = NULL;
			// Same credential scope as the response-time lookup in process_handshake_response()
			// (#5987): ADMIN/STATS resolve against the Admin scope, everything else against
			// USERNAME_FRONTEND. The two lookups must agree or the challenge method and the
			// verification would be chosen from different credentials.
			char* stored = GloPgAuth->lookup((char*)user, cred_scope_for_session((*myds)->sess->session_type),
							&_ssl, &_hg, &_tp, &_ff, &_mc, &_sha, &_attr);
			if (stored) {
				bool reject = false; // on reject we still challenge with the floor method; the response handler mocks
				selected = (AUTHENTICATION_METHOD) pgsql_reconcile_auth_method(
						floor, (int)get_password_type(stored), &reject);
				free(stored);
				if (_sha) free(_sha);
				if (_attr) free(_attr);
			}
			// unknown user: `selected` stays = floor; the response handler detects the miss and mocks.
			// Known limitation (#6349): with a floor below SCRAM, a known user whose stored secret
			// maps to a different method than the floor (a SCRAM verifier under an md5/cleartext
			// floor, an md5 hash under a cleartext floor) is challenged differently from an unknown
			// user, so the first server message can reveal that the user exists. PostgreSQL has the
			// same property (unknown roles get the password_encryption method). Not reachable with
			// the default SCRAM floor, nor when every stored secret follows the floor.
		}
	}

#ifdef PROXYSQL31
	// Like PostgreSQL, offer SCRAM-SHA-256-PLUS next to SCRAM-SHA-256 on every TLS connection and
	// let the client choose. Without it, a client set to channel_binding=require cannot log in.
	// Depends only on TLS and the certificate, never on the user, so unknown users get the same offer.
	if (selected == AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256 && (*myds)->encrypted && (*myds)->ssl) {
		unsigned char cbind_input[88];
		if (pgsql_frontend_cbind_input((*myds)->ssl, cbind_input, sizeof(cbind_input)) > 0)
			selected = AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256_PLUS;
	}
#endif // PROXYSQL31

	switch (selected) {

	case AUTHENTICATION_METHOD::NO_PASSWORD:
		pgpkt.write_generic(type, "i", PG_PKT_AUTH_OK);
		break;
	case AUTHENTICATION_METHOD::CLEAR_TEXT_PASSWORD:
		pgpkt.write_generic(type, "i", PG_PKT_AUTH_PLAIN);
		break;
	case AUTHENTICATION_METHOD::MD5_PASSWORD:
		memset((*myds)->tmp_login_salt, 0, sizeof((*myds)->tmp_login_salt));
		if (RAND_bytes((*myds)->tmp_login_salt, sizeof((*myds)->tmp_login_salt)) != 1) {
			proxy_error("RAND_bytes() failed generating PostgreSQL login salt\n");
			return false;
		}
		pgpkt.write_generic(type, "ib", PG_PKT_AUTH_MD5, (*myds)->tmp_login_salt, sizeof((*myds)->tmp_login_salt));
		break;
	case AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256:
		pgpkt.write_generic(type, "iss", PG_PKT_AUTH_SASL, "SCRAM-SHA-256", "");
		break;
	case AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256_PLUS:
		// Both mechanisms, PLUS first as PostgreSQL lists them: a client that does not bind
		// (channel_binding=disable) must still find plain SCRAM.
		pgpkt.write_generic(type, "isss", PG_PKT_AUTH_SASL, "SCRAM-SHA-256-PLUS", "SCRAM-SHA-256", "");
		break;
	default:
		assert(0);
	}

	(*myds)->auth_method = selected;
	(*myds)->auth_next_pkt_type = 'p';

	if (send == true) {
		auto buff = pgpkt.detach();
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
		(*myds)->DSS = STATE_SERVER_HANDSHAKE;
		(*myds)->sess->status = CONNECTING_CLIENT;
	}
	//if (len) { *len = size; }
	//if (_ptr) { *_ptr = (void*)ptr; }

	return true;
}

bool PgSQL_Protocol::get_header(unsigned char* pkt, unsigned int pkt_len, pgsql_hdr* hdr) {
	unsigned int type;
	uint32_t len;
	unsigned int got;
	unsigned int avail;
	uint16_t len16;
	uint8_t type8;
	uint32_t code;
	uint32_t version = 0;
	//const uint8_t* ptr;

	unsigned int read_pos = 0;

	if (pkt_len < NEW_HEADER_LEN) {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Packet received is less than %d bytes\n", NEW_HEADER_LEN);
		return false;
	}

	// below check is not needed 
	//if (read_pos + 1 > pkt_len) {
	//	return false;
	//}
	//

	type8 = pkt[read_pos++];
	type = type8;

	if (type != 0) {
		/*
		 * Regular (v3) packet, starts with type byte and
		 * 4-byte length.
		 */

		if (read_pos + 4 > pkt_len)
			return false;

		 /* wire length does not include type byte */
		if (!get_uint32be(pkt + read_pos, &len))
			return false;
		read_pos+=4;
		len++;
		got = NEW_HEADER_LEN;
	}
	else {
		/*
		 * Startup/special (formerly v2) packet, formally
		 * starts with 4-byte length.  We assume the first
		 * byte is zero because in current use they shouldn't
		 * be that long to have more than zero in the MSB.
		 */

		 // below check is not needed 
		 //if (read_pos + 1 > pkt_len) {
		 //	return false;
		 //}
		 //

		 /* second byte should also be zero */
		type8 = pkt[read_pos++];

		if (type8 != 0) {
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Unknown special packet\n");
			return false;
		}

		/* don't tolerate partial pkt */
		if ((pkt_len - read_pos) < OLD_HEADER_LEN - 2) {
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "Special packet is less than %d bytes\n", OLD_HEADER_LEN);
			return false;
		}

		if (read_pos + 2 > pkt_len)
			return false;

		if (!get_uint16be(pkt + read_pos, &len16))
			return false;

		read_pos += 2;
		len = len16;

		/* 4-byte code follows */
		if (!get_uint32be(pkt + read_pos, &code))
			return false;

		read_pos += 4;

		if (code == PG_PKT_CANCEL) {
			type = PG_PKT_CANCEL;
		}
		else if (code == PG_PKT_SSLREQ) {
			type = PG_PKT_SSLREQ;
#ifdef PROXYSQL31
			version = code;
#endif
		}
		else if (code == PG_PKT_GSSENCREQ) {
			type = PG_PKT_GSSENCREQ;
#ifdef PROXYSQL31
			version = code;
#endif
		}
		else if ((code >> 16) == (PG_PROTOCOL_LATEST >> 16)) {
			// Every minor version of the major we speak is accepted here, including ones we do
			// not implement. The minor version is a negotiable number in this protocol, so
			// refusing it at this point would close the socket on a client that only needs to be
			// told which version we speak. process_startup_packet() answers it. Deriving the
			// major from PG_PROTOCOL_LATEST keeps this gate and the version we advertise in
			// agreement.
			type = PG_PKT_STARTUP;
			version = code;
		}
		else {
			// Every other code in this position is a protocol version, which is how PostgreSQL
			// reads it too; version 2 lands here as well. Carrying it through instead of failing
			// here lets the startup handler say which version was asked for.
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 7, "unsupported startup pkt: len=%u code=%u\n", len, code);
			type = PG_PKT_STARTUP_UNSUPPORTED;
			version = code;
		}
		got = OLD_HEADER_LEN;
	}

	/* don't believe nonsense */
	if (len < got || len > 2147483647)
		return false;

	/* store pkt info */
	hdr->type = type;
	hdr->len = len;
	hdr->version = version;

	/* fill pkt with only data for this packet */
	if (len > pkt_len - read_pos) {
		avail = pkt_len - read_pos;
	}
	else {
		avail = len;
	}

	hdr->data.ptr = pkt + read_pos;
	hdr->data.size = avail;
	read_pos += avail;

	if (read_pos > pkt_len)
		return false;

	return true;
}

unsigned int get_string(const char* data, unsigned int len, const char** dst_p)
{
	const char* res = data;
	const char* nul = (const char*)memchr(res, 0, len);
	if (!nul)
		return 0;
	*dst_p = res;
	return (nul + 1 - data);
}

bool pgsql_parse_sasl_initial_response(const unsigned char* data, uint32_t size, const char** mech,
	const unsigned char** response, uint32_t* response_len) {
	if (data == NULL || size == 0) {
		return false;
	}
	// Mechanism name, NUL-terminated. get_string() returns the offset just past the NUL, which
	// can be 'size' when the NUL is the last byte of the message.
	const uint32_t pos = get_string((const char*)data, size, mech);
	if (pos == 0) {
		return false;
	}
	// The 4-byte length must lie inside the message: get_uint32be() reads 4 bytes
	// unconditionally (GHSA-5xv5-24pg-gmq8).
	if (size - pos < 4) {
		return false;
	}
	uint32_t len = 0;
	get_uint32be(data + pos, &len);
	const uint32_t avail = size - pos - 4;
	// Also rejects -1 ("no initial response"): SCRAM needs the client-first-message.
	if (len > avail) {
		return false;
	}
	*response = data + pos + 4;
	*response_len = len;
	return true;
}

bool PgSQL_Protocol::load_conn_parameters(pgsql_hdr* pkt)
{
	uint32_t offset = 0;

	while (offset < pkt->data.size) {
		char* nameptr = (char*)pkt->data.ptr + offset;
		uint32_t valoffset;
		char* valptr;

		if (*nameptr == '\0')
			break;			// found terminator

		// Find null terminator for name within bounds
		const char* name_nul = (const char*)memchr(nameptr, 0, pkt->data.size - offset);
		if (!name_nul)
			break; // malformed: name not null-terminated

		valoffset = offset + (name_nul - nameptr) + 1;
		
		if (valoffset >= pkt->data.size)
			break;			// missing value, will complain below

		valptr = (char*)pkt->data.ptr + valoffset;

		// Find null terminator for value within bounds
		const char* val_nul = (const char*)memchr(valptr, 0, pkt->data.size - valoffset);
		if (!val_nul)
			break; // malformed: name not null-terminated

		(*myds)->myconn->conn_params.set_value(nameptr, valptr);

		offset = valoffset + (val_nul - valptr) + 1;
	}

	if (offset != pkt->data.size - 1) {
		proxy_error("Malformed startup packet was received from client %s:%d\n", (*myds)->addr.addr, (*myds)->addr.port);
		return false;
	}

	return true;

}

bool PgSQL_Protocol::process_startup_packet(unsigned char* pkt, unsigned int len, bool& ssl_request) {
	
	ssl_request = false;
	pgsql_hdr hdr{};
	if (!get_header(pkt, len, &hdr)) {
		// The caller closes the connection on false. Without a message the client sees nothing but
		// a dropped socket and can only report a generic connection failure.
		proxy_error("Malformed startup packet received from client %s:%d\n", (*myds)->addr.addr, (*myds)->addr.port);
		generate_error_packet(true, false, "invalid startup packet",
			PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
		return false;
	}

#ifdef PROXYSQL31
	// v3.1+ only. One SSLRequest and one GSSENCRequest per connection, as in PostgreSQL's
	// ProcessStartupPacket() ssl_done / gss_done. A repeat falls through to the refusal below.
	if (hdr.type == PG_PKT_SSLREQ && !(*myds)->startup_ssl_done) {
		// Never offer TLS on a connection that is already encrypted.
		const bool accept_ssl = pgsql_thread___have_ssl && !(*myds)->encrypted;
		char* ssl_supported = (char*)malloc(1);
		*ssl_supported = accept_ssl ? 'S' : 'N';
		(*myds)->PSarrayOUT->add((void*)ssl_supported, 1);
		(*myds)->sess->writeout();
		if (accept_ssl) {
			(*myds)->encrypted = true;
			(*myds)->startup_gss_done = true;
		}
		(*myds)->startup_ssl_done = true;
		ssl_request = true;
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p. SSL_REQUEST:'%c'\n", (*myds)->sess, (*myds), accept_ssl ? 'S' : 'N');
		return true;
	}

	if (hdr.type == PG_PKT_GSSENCREQ && !(*myds)->startup_gss_done) {
		// We do not speak GSSAPI encryption. PostgreSQL answers 'N' and lets the client fall back
		// to SSL or plaintext on the same connection; closing instead strands a client that only
		// offered it. Reusing ssl_request here means "reply sent, wait for the real startup packet".
		char* gss_supported = (char*)malloc(1);
		*gss_supported = 'N';
		(*myds)->PSarrayOUT->add((void*)gss_supported, 1);
		(*myds)->sess->writeout();
		(*myds)->startup_gss_done = true;
		ssl_request = true;
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p. GSSENC_REQUEST:'N'\n", (*myds)->sess, (*myds));
		return true;
	}
#else
	if (hdr.type == PG_PKT_SSLREQ) {
		const bool have_ssl = pgsql_thread___have_ssl;
		char* ssl_supported = (char*)malloc(1);
		*ssl_supported = have_ssl ? 'S' : 'N';
		(*myds)->PSarrayOUT->add((void*)ssl_supported, 1);
		(*myds)->sess->writeout();
		(*myds)->encrypted = have_ssl;
		ssl_request = true;
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p. SSL_REQUEST:'%c'\n", (*myds)->sess, (*myds), have_ssl ? 'S' : 'N');
		return true;
	}

	if (hdr.type == PG_PKT_GSSENCREQ) {
		// We do not speak GSSAPI encryption. PostgreSQL answers 'N' and lets the client fall back
		// to SSL or plaintext on the same connection; closing instead strands a client that only
		// offered it. Reusing ssl_request here means "reply sent, wait for the real startup packet".
		char* gss_supported = (char*)malloc(1);
		*gss_supported = 'N';
		(*myds)->PSarrayOUT->add((void*)gss_supported, 1);
		(*myds)->sess->writeout();
		ssl_request = true;
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p. GSSENC_REQUEST:'N'\n", (*myds)->sess, (*myds));
		return true;
	}
#endif

	if (hdr.type == PG_PKT_CANCEL) {	
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p. CANCEL_REQUEST packet received. len=%u\n", (*myds)->sess, (*myds), len);

		/*
		 * CancelRequest Message Format
		 *
		 * Int32 (16)
		 *   - Length of message contents in bytes (includes self).
		 *
		 * Int32 (80877102)
		 *   - Cancel request code.
		 *   - Encodes 1234 in the high 16 bits and 5678 in the low 16 bits.
		 *   - Must not match any protocol version number.
		 *
		 * Int32
		 *   - Process ID of the target backend.
		 *
		 * Byten
		 *   - Secret key for the target backend.
		 *   - Runs until the end of the message (length field defines size).
		 *   - Maximum length: 256 bytes.
		 */
		if (len < 16 || len > 268) { // 16 = min length, 268 = max length (12 + 256)
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5,
				"Session=%p , DS=%p. malformed cancel request packet (len=%u)\n",
				(*myds)->sess, (*myds), len);
			return false;
		}
		
		// --- Parse fields from payload ---
		int offset = 0;
		uint32 pid = 0;
		uint32 key = 0;

		// Backend PID
		if (!get_uint32be((unsigned char*)hdr.data.ptr + offset, &pid)) {
			return false;
		}
		offset += 4;
		
		// Secret key
		if (!get_uint32be((unsigned char*)hdr.data.ptr + offset, &key)) {
			return false;
		}
		offset += 4;

		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8,
			"Session=%p , DS=%p. Cancel request for pid=%u key=%u\n",
			(*myds)->sess, (*myds), pid, key);

		GloPTH->kill_connection_or_query(pid, key, nullptr, true);
		
		// close connection
		return false;
	}

	if (hdr.type != PG_PKT_STARTUP) {
		char errmsg[128];
		snprintf(errmsg, sizeof(errmsg), "unsupported frontend protocol %u.%u: server supports %u.0 to %u.%u",
			hdr.version >> 16, hdr.version & 0xFFFF,
			PG_PROTOCOL_LATEST >> 16, PG_PROTOCOL_LATEST >> 16, PG_PROTOCOL_LATEST & 0xFFFF);
		proxy_error("%s. Client %s:%d\n", errmsg, (*myds)->addr.addr, (*myds)->addr.port);
		generate_error_packet(true, false, errmsg, PGSQL_ERROR_CODES::ERRCODE_FEATURE_NOT_SUPPORTED, true);
		return false;
	}

	if (!load_conn_parameters(&hdr)) {
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p. malformed startup packet.\n", (*myds)->sess, (*myds));
		generate_error_packet(true, false, "invalid startup packet layout: expected terminator as last byte", 
			PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
		return false;
	}

	const unsigned char* user = (unsigned char*)(*myds)->myconn->conn_params.get_value(PG_USER);

	if (!user || *user == '\0') {
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p. no username supplied.\n", (*myds)->sess, (*myds));
		generate_error_packet(true, false, "no PostgreSQL user name specified in startup packet", 
			PGSQL_ERROR_CODES::ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION, true);
		return false;
	}

	// A minor version we do not implement, and any protocol extension the client asked for, are
	// answered with NegotiateProtocolVersion: we name the version we do speak and the client
	// continues at it. Only the major version is fatal. This message has to be queued before the
	// authentication request the caller generates next, which is the order PostgreSQL sends them in.
	std::vector<std::string> unsupported_options;
	auto& params = (*myds)->myconn->conn_params.connection_parameters;
	for (auto it = params.begin(); it != params.end(); ) {
		if (strncmp(it->first.c_str(), "_pq_.", 5) == 0) {
			unsupported_options.push_back(it->first);
			// Dropped as well as reported: a leftover _pq_. key is not a setting, and would
			// otherwise be forwarded to the backend as one and rejected there.
			it = params.erase(it);
		} else {
			++it;
		}
	}

	if ((hdr.version & 0xFFFF) > (PG_PROTOCOL_LATEST & 0xFFFF) || unsupported_options.empty() == false) {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 8, "Session=%p , DS=%p. Negotiating protocol %u.%u down to %u.%u, %lu unsupported option(s)\n",
			(*myds)->sess, (*myds), hdr.version >> 16, hdr.version & 0xFFFF,
			PG_PROTOCOL_LATEST >> 16, PG_PROTOCOL_LATEST & 0xFFFF, unsupported_options.size());
		PG_pkt pgpkt{};
		pgpkt.write_NegotiateProtocolVersion(PG_PROTOCOL_LATEST, unsupported_options);
		auto buff = pgpkt.detach();
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	}

	(*myds)->DSS = STATE_SERVER_HANDSHAKE;

	return true;
}

char* extract_password(const pgsql_hdr* hdr, uint32_t* len) {
	char* pass = NULL;
	uint32_t pass_len = hdr->data.size;

	if (pass_len == 0) 
		return NULL;

	pass = (char*)malloc(pass_len + 1);
	memcpy(pass, hdr->data.ptr, pass_len);
	pass[pass_len] = 0;

	if (pass_len) {
		if (pass[pass_len - 1] == 0) {
			pass_len--; // remove the extra 0 if present
		}
	}

	if (len) *len = pass_len;
	return pass;
}

bool PgSQL_Protocol::parse_options(const char* options, std::vector<std::pair<std::string, std::string>>& options_list) {
	options_list.clear();

	if (!options) {
		return true;
	}

	const std::string input(options);
	size_t pos = 0;
	const size_t len = input.size();

	while (pos < len) {
		// Skip leading whitespace
		while (pos < len && fast_isspace(input[pos])) {
			++pos;
		}

		if (pos >= len) {
			break;
		}

		// Must start with -c or --
		const bool has_prefix = (input.compare(pos, 2, "-c") == 0 ||
		                         input.compare(pos, 2, "--") == 0);
		if (!has_prefix) {
			// Reject malformed options - token doesn't start with -c or --
			proxy_error("Invalid options parameter: token must start with '-c' or '--'\n");
			options_list.clear();
			return false;
		}
		pos += 2; // Skip prefix

		// Skip whitespace after prefix
		while (pos < len && fast_isspace(input[pos])) {
			++pos;
		}

		if (pos >= len) {
			break; // Nothing after -c
		}

		// Parse key (until = or whitespace)
		const size_t key_start = pos;
		while (pos < len && !fast_isspace(input[pos]) && input[pos] != '=') {
			++pos;
		}

		if (pos >= len || input[pos] != '=') {
			// No equals found - malformed
			proxy_error("Invalid options parameter: missing '=' after parameter name\n");
			options_list.clear();
			return false;
		}

		std::string key = input.substr(key_start, pos - key_start);
		if (key.empty()) {
			proxy_error("Invalid options parameter: empty key before '='\n");
			options_list.clear();
			return false;
		}

		++pos; // Skip =

		// Parse value
		std::string value;
		bool last_was_escape = false;
		bool unescaped_space = false;

		while (pos < len) {
			const char c = input[pos];

			if (fast_isspace(c) && !last_was_escape) {
				// Check if this space separates options (followed by -c or --)
				size_t next = pos + 1;
				while (next < len && fast_isspace(input[next])) {
					++next;
				}

				const bool is_separator = (next < len &&
				    (input.compare(next, 2, "-c") == 0 ||
				     input.compare(next, 2, "--") == 0));

				if (is_separator) {
					break; // Valid separator
				}

				// Unescaped space within value
				unescaped_space = true;
				break;
			}

			if (c == '\\' && !last_was_escape) {
				last_was_escape = true;
			} else {
				value += c;
				last_was_escape = false;
			}
			++pos;
		}

		if (unescaped_space) {
			proxy_error("Invalid options parameter: unescaped space in value for '%s'. "
			           "Use backslash before space or quote the value.\n", key.c_str());
			options_list.clear();
			return false;
		}

		// Normalize key to lowercase
		std::transform(key.begin(), key.end(), key.begin(),
		              [](unsigned char c) { return std::tolower(c); });

		options_list.emplace_back(std::move(key), std::move(value));
	}

	return true;
}

namespace {

struct FrontendKeepaliveOption {
	const char* name;
	int socket_option;
	const pgsql_variable_validator& validator;
};

const FrontendKeepaliveOption frontend_keepalive_options[] = {
	{ "tcp_keepalives_count",
#ifdef TCP_KEEPCNT
		TCP_KEEPCNT,
#else
		-1,
#endif
		pgsql_variable_validator_tcp_keepalives_count },
	{ "tcp_keepalives_idle",
#ifdef TCP_KEEPIDLE
		TCP_KEEPIDLE,
#elif defined(TCP_KEEPALIVE)
		TCP_KEEPALIVE,
#else
		-1,
#endif
		pgsql_variable_validator_tcp_keepalives_seconds },
	{ "tcp_keepalives_interval",
#ifdef TCP_KEEPINTVL
		TCP_KEEPINTVL,
#else
		-1,
#endif
		pgsql_variable_validator_tcp_keepalives_seconds }
};

using FrontendKeepaliveValues = std::array<int, std::size(frontend_keepalive_options)>;

const char* apply_frontend_keepalives(int fd, const FrontendKeepaliveValues& values) {
	// Zero leaves the listener's defaults in place. The listener also controls
	// whether frontend TCP keepalive is enabled at all.
	if (!pgsql_thread___use_tcp_keepalive ||
		std::none_of(values.begin(), values.end(), [](int value) { return value > 0; })) return nullptr;

	sockaddr_storage address {};
	socklen_t length = sizeof(address);
	if (getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) return "frontend socket";
	if (address.ss_family != AF_INET && address.ss_family != AF_INET6) return nullptr;

	for (size_t i = 0; i < values.size(); ++i) {
		const auto& option = frontend_keepalive_options[i];
		if (values[i] > 0 && (option.socket_option < 0 ||
			setsockopt(fd, IPPROTO_TCP, option.socket_option, &values[i], sizeof(values[i])) != 0)) {
			return option.name;
		}
	}
	const int enabled = 1;
	return setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &enabled, sizeof(enabled)) == 0 ? nullptr : "SO_KEEPALIVE";
}

} // namespace

EXECUTION_STATE PgSQL_Protocol::process_handshake_response_packet(unsigned char* pkt, unsigned int len) {
#ifdef DEBUG
	//if (dump_pkt) { __dump_pkt(__func__, pkt, len); }
#endif

	char* user = NULL;
	char* pass = NULL;

	char* password = NULL;
	//char* db = NULL;
	char* attributes = NULL;
	void* sha1_pass = NULL;
	int max_connections;
	int default_hostgroup = -1;
	//enum proxysql_session_type session_type = (*myds)->sess->session_type;
	bool using_password = false;
	bool transaction_persistent = true;
	bool fast_forward = false;
	bool _ret_use_ssl = false;
	EXECUTION_STATE ret = EXECUTION_STATE::FAILED;
	bool mock = false; // assigned after the credential lookup below; declared here, before the
	                   // function's gotos, so a `goto __exit` can't cross its initialization.
	bool pinned = false; // set when this packet reuses the secret the login started on; same reason
	                     // as `mock` for being declared up here.

	pgsql_hdr hdr{};
	// These three aborts leave the login dead, so they go through the exit label rather than
	// returning: that is where a secret kept for a still-pending login gets wiped.
	if (!get_header(pkt, len, &hdr)) {
		goto __exit_process_pkt_handshake_response;
	}

	if (hdr.data.size == 0) {
		goto __exit_process_pkt_handshake_response;
	}

	if (hdr.type != (*myds)->auth_next_pkt_type) {
		goto __exit_process_pkt_handshake_response;
	}

	user = (char*)(*myds)->myconn->conn_params.get_value(PG_USER);

	if (!user || *user == '\0') {
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Client password pkt before startup packet.\n", (*myds)->sess, (*myds), user);
		generate_error_packet(true, false, "client password pkt before startup packet", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
		goto __exit_process_pkt_handshake_response;
	}

	// ADMIN/STATS sessions resolve against the Admin credential scope; see
	// cred_scope_for_session(). On the stable tier this is USERNAME_FRONTEND and
	// behaviour is unchanged. See #5987.
	password = GloPgAuth->lookup((char*)user, cred_scope_for_session((*myds)->sess->session_type), &_ret_use_ssl, &default_hostgroup, &transaction_persistent, &fast_forward, &max_connections, &sha1_pass, &attributes);

	/* Put back the secret this login started on: the client's answer was computed against it, and
	 * everything below reads `password`. A user deleted mid-login makes this lookup come back empty,
	 * which skips the restore and leaves the rejection further down to refuse the login. */
	pinned = (password != NULL && (*myds)->pending_auth_secret != NULL);
	if (pinned) {
		OPENSSL_cleanse(password, strlen(password));
		free(password);
		password = (*myds)->pending_auth_secret;
		(*myds)->pending_auth_secret = NULL;
	}

	if (password) {
#ifdef DEBUG
		char* tmp_pass = strdup(password);
		int lpass = strlen(tmp_pass);
		for (int i = 2; i < lpass - 1; i++) {
			tmp_pass[i] = '*';
		}
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , username='%s' , password='%s'\n", (*myds)->sess, (*myds), user, tmp_pass);
		free(tmp_pass);
#endif // debug
		if (pinned) {
			/* The first packet of this login already applied hostgroup, attributes and the rest from
			 * the same row the secret above came from. Taking the fresh ones now would build the
			 * session out of two different reloads -- old credential, new routing -- and send the
			 * pre-rotation password to the post-rotation server pool.
			 *
			 * Note that `pinned` decides two things at once: reuse the earlier secret, and skip
			 * these fields because an earlier packet already set them. Holding a secret from before
			 * the first password packet would need those two separated, or the fields would never
			 * be set at all. */
			free(attributes);
		} else {
			(*myds)->sess->default_hostgroup = default_hostgroup;
			//(*myds)->sess->default_schema = default_schema; // just the pointer is passed
			if ((*myds)->sess->user_attributes) free((*myds)->sess->user_attributes);
			(*myds)->sess->user_attributes = attributes; // just the pointer is passed
			//(*myds)->sess->schema_locked = schema_locked;
			(*myds)->sess->transaction_persistent = transaction_persistent;
			(*myds)->sess->session_fast_forward = SESSION_FORWARD_TYPE_NONE; // default
			if ((*myds)->sess->session_type == PROXYSQL_SESSION_PGSQL) {
				(*myds)->sess->session_fast_forward = fast_forward ? SESSION_FORWARD_TYPE_PERMANENT : SESSION_FORWARD_TYPE_NONE;
			}
			(*myds)->sess->user_max_connections = max_connections;
			(*myds)->sess->use_ssl = _ret_use_ssl;
		}
	} else {

		if (
			((*myds)->sess->session_type == PROXYSQL_SESSION_ADMIN)
			||
			((*myds)->sess->session_type == PROXYSQL_SESSION_STATS)
			||
			((*myds)->sess->session_type == PROXYSQL_SESSION_SQLITE)
			) {
			if (strcmp((const char*)user, pgsql_thread___monitor_username) == 0) {
				(*myds)->sess->default_hostgroup = STATS_HOSTGROUP;
				(*myds)->sess->default_schema = strdup((char*)"main"); // just the pointer is passed
				(*myds)->sess->schema_locked = false;
				(*myds)->sess->transaction_persistent = false;
				(*myds)->sess->session_fast_forward = SESSION_FORWARD_TYPE_NONE;
				(*myds)->sess->user_max_connections = 0;
				password = l_strdup(pgsql_thread___monitor_password);
			}
		}

		if (attributes) free(attributes);
	}

	// Anti-enumeration: an unknown user, or a known user whose stored secret is too weak for the
	// floor (e.g. an md5 hash under a SCRAM floor), runs the SAME handshake against a mock secret and
	// fails identically to a wrong password — so the client cannot tell them apart. The challenge
	// method was already chosen in generate_pkt_initial_handshake; here we only decide real-verify vs mock.
	if (!password) {
		mock = true; // unknown frontend user
	} else {
		// Derive mock from the method already committed in generate_pkt_initial_handshake, a floor change between the 		     	     // challenge and this password packet must not flip a valid in-flight login into the mock-fail path. 
		// The sole reject case is an md5 secret challenged under SCRAM (md5 too weak for a SCRAM floor).
		// SCRAM with PLUS offered is still SCRAM: without it here an md5 secret skips the mock and
		// fails early with a different error than an unknown user, which reveals that the user exists.
		mock = ((*myds)->auth_method == AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256 ||
			(*myds)->auth_method == AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256_PLUS) &&
			get_password_type(password) == PASSWORD_TYPE_MD5;
	}

	if (password || mock) {
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s' , auth_method=%s , mock=%d\n", (*myds)->sess, (*myds), user, AUTHENTICATION_METHOD_STR[(int)(*myds)->auth_method], mock ? 1 : 0);
		switch ((*myds)->auth_method) {
		case AUTHENTICATION_METHOD::MD5_PASSWORD:
		{
			uint32_t pass_len = 0;
			pass = extract_password(&hdr, &pass_len);
			using_password = (pass_len > 0);
			if (mock) break; // anti-enum: unknown/too-weak user — consume the response, fail generically

			if (pass_len) {
				if (pass[pass_len - 1] == 0) {
					pass_len--; // remove the extra 0 if present
				}
			}

			if (!pass || *pass == '\0') {
				// No dedicated error here: it would only be sent for known users, and so tell them
				// apart from unknown ones (anti-enumeration, #6349). Fail like a wrong password.
				proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Empty password returned by client.\n", (*myds)->sess, (*myds), user);
				break;
			}

			unsigned char md5_digest[MD5_DIGEST_LENGTH];
			char md5_string[MD5_DIGEST_LENGTH * 2 + sizeof((*myds)->tmp_login_salt)];
			EVP_MD_CTX* md5_context = EVP_MD_CTX_new();
			unsigned int md5_len = 0;
			// Fill md5_string[0..31] with the hex of md5(password+username). If the stored secret is
			// already an md5 hash ("md5"+32hex), reuse those 32 hex chars directly — no plaintext needed.
			if (get_password_type(password) == PASSWORD_TYPE_MD5) {
				memcpy(md5_string, password + 3, MD5_DIGEST_LENGTH * 2);
			} else {
				EVP_DigestInit_ex(md5_context, EVP_md5(), NULL);
				EVP_DigestUpdate(md5_context, password, strlen(password));
				EVP_DigestUpdate(md5_context, user, strlen(user));
				EVP_DigestFinal_ex(md5_context, md5_digest, &md5_len);
				for (int i = 0; i < MD5_DIGEST_LENGTH; i++) {
					snprintf(&md5_string[i * 2], 3, "%02x", (unsigned int)md5_digest[i]);
				}
			}
			//
			memcpy(md5_string+(MD5_DIGEST_LENGTH*2), (*myds)->tmp_login_salt, sizeof((*myds)->tmp_login_salt));
			EVP_DigestInit_ex(md5_context, EVP_md5(), NULL);
			EVP_DigestUpdate(md5_context, md5_string, (MD5_DIGEST_LENGTH*2)+sizeof((*myds)->tmp_login_salt));
			EVP_DigestFinal_ex(md5_context, md5_digest, &md5_len);
			EVP_MD_CTX_free(md5_context);
			memcpy(md5_string, "md5", 3);
			for (int i = 0, j = 3;  i < MD5_DIGEST_LENGTH; i++, j+=2) {
				snprintf(&md5_string[j], 3, "%02x", (unsigned int)md5_digest[i]);
			}

			if (strlen(md5_string) == pass_len && CRYPTO_memcmp(md5_string, pass, pass_len) == 0) {
				ret = EXECUTION_STATE::SUCCESSFUL;
			}
		}
		break;
		case AUTHENTICATION_METHOD::CLEAR_TEXT_PASSWORD:
		{
			uint32_t pass_len = 0;
			pass = extract_password(&hdr, &pass_len);
			using_password = (pass_len > 0);
			if (mock) break; // anti-enum: unknown/too-weak user — consume the response, fail generically

			if (!pass || *pass == '\0') {
				// Same as the MD5 branch: fail like a wrong password, no dedicated error (#6349).
				proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Empty password returned by client.\n", (*myds)->sess, (*myds), user);
				break;
			}

			if (strlen(password) == pass_len && CRYPTO_memcmp(password, pass, pass_len) == 0) {
				ret = EXECUTION_STATE::SUCCESSFUL;
			}
		}
		break;
		case AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256_PLUS: // SCRAM with PLUS also offered: same exchange
		case AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256:
		{
			const char* mech;
			uint32_t length;
			const unsigned char* data;
			using_password = true;

			if ((*myds)->scram_state == NULL) {
				(*myds)->scram_state = scram_state_init();
			}

			PgCredentials stored_user_info{ '\0' };
			snprintf(stored_user_info.name, sizeof(stored_user_info.name), "%.*s", (int)(sizeof(stored_user_info.name) - 1), user);
			// `password` is NULL on the anti-enumeration path (unknown frontend user -> mock=true):
			// the `if (password || mock)` guard above lets NULL reach here, and "%.*s" with a NULL
			// argument is UB. stored_user_info was value-initialised, so passwd stays "" for the mock.
			if (password)
				snprintf(stored_user_info.passwd, sizeof(stored_user_info.passwd), "%.*s", (int)(sizeof(stored_user_info.passwd) - 1), password);
			stored_user_info.mock_auth = mock; // unknown/too-weak -> mock SCRAM (deterministic fake salt), fails like a wrong password

			if (!(*myds)->scram_state->server_nonce) {
				/* process as SASLInitialResponse */
				const unsigned char* initial_response = NULL;
				if (!pgsql_parse_sasl_initial_response((const unsigned char*)hdr.data.ptr, hdr.data.size,
					&mech, &initial_response, &length)) {
					proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Malformed SASLInitialResponse.\n", (*myds)->sess, (*myds), user);
					break;
				}

				proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Selected SASL mechanism: %s.\n", (*myds)->sess, (*myds), user, mech);
				// PLUS is accepted only when it was offered: on a plain connection there is no
				// certificate to bind to.
				const bool plus_offered = (*myds)->auth_method == AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256_PLUS;
				const bool plus_selected = plus_offered && strcmp(mech, "SCRAM-SHA-256-PLUS") == 0;
				if (!plus_selected && strcmp(mech, "SCRAM-SHA-256") != 0) {
					proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Client selected an invalid SASL authentication mechanism: %s.\n", (*myds)->sess, (*myds), user, mech);
					generate_error_packet(true, false, "client selected an invalid SASL authentication mechanism",
						PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
					break;
				}
				if (plus_selected) {
					// The binding data the client must prove it saw. Installed before client-first
					// for every user, known or not, so the mock exchange checks it the same way.
					unsigned char cbind_input[88];
					int cbind_len = pgsql_frontend_cbind_input((*myds)->ssl, cbind_input, sizeof(cbind_input));
					if (cbind_len < 0) {
						proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Could not hash the certificate for SCRAM-SHA-256-PLUS.\n", (*myds)->sess, (*myds), user);
						generate_error_packet(true, false, "SASL authentication failed", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
						break;
					}
					scram_state_set_cbind_input((*myds)->scram_state, (const char*)cbind_input, cbind_len);
				}

				if (!scram_handle_client_first((*myds)->scram_state, &stored_user_info, initial_response, length)) {
					proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SASL authentication failed\n", (*myds)->sess, (*myds),  user);
					generate_error_packet(true, false, "SASL authentication failed", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
					break;
				}

				ret = EXECUTION_STATE::PENDING;
			}
			else {
				/* process as SASLResponse */
				//length = mbuf_avail_for_read(&pkt->data);
				//if (!mbuf_get_bytes(&pkt->data, length, &data))
				//	return false;

				data = (const unsigned char*)hdr.data.ptr;
				length = hdr.data.size;

				const bool proof_verified = scram_handle_client_final((*myds)->scram_state, &stored_user_info, data, length);
				if (proof_verified && password) {
					/* Persist the harvested ClientKey + the verifier's ServerKey onto the long-lived
					 * client userinfo so the backend connection can hand them to libpq. Harvest ONLY
					 * when the stored secret IS a SCRAM verifier: for a plaintext-stored user the SCRAM
					 * exchange runs against an ad-hoc verifier whose random salt will not match the
					 * backend's rolpassword, so those keys must never be reused on the backend leg.
					 * (Gating on scram_state->adhoc is insufficient — it stays false on a plaintext
					 * user's 2nd+ login when the verifier cache hits.) */
					if (password && get_password_type(password) == PASSWORD_TYPE_SCRAM_SHA_256) {
						memcpy(userinfo->scram_client_key,
							(*myds)->scram_state->ClientKey,
							sizeof(userinfo->scram_client_key));
						memcpy(userinfo->scram_server_key,
							(*myds)->scram_state->ServerKey,
							sizeof(userinfo->scram_server_key));
						userinfo->has_scram_keys = true;
					}

					free_scram_state((*myds)->scram_state);
					(*myds)->scram_state = NULL;
					//if (!finish_client_login(client))
					//	return false;
					//welcome_client();
					ret = EXECUTION_STATE::SUCCESSFUL;
				}
				else if (proof_verified) {
					/* The proof verified but the credential is gone: the user was removed by a LOAD
					 * PGSQL USERS TO RUNTIME between client-first and client-final. Verification runs
					 * against scram_state, built from the secret that existed at client-first, so it
					 * still succeeds -- and without this guard the login counts as SUCCESSFUL and the
					 * block below strdup()s a NULL password, taking the whole process down.
					 *
					 * Keyed on proof_verified, not on !password: an unknown username also reaches
					 * client-final with password==NULL (that is the anti-enumeration mock exchange),
					 * but its proof cannot verify against the mock secret, so it belongs on the
					 * ordinary failure path below and must not log an error on every bad-username
					 * attempt.
					 *
					 * ret stays FAILED, so the session emits the same generic "Access denied" the
					 * wrong-password path does and a removed user remains indistinguishable from a
					 * bad password. */
					proxy_error("Session=%p , DS=%p , user='%s'. Credential removed during the SCRAM exchange; rejecting the login\n",
						(*myds)->sess, (*myds), user);
				}
				else {
					proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SASL authentication failed.\n", (*myds)->sess, (*myds), user);
					//generate_error_packet(false, "SASL authentication failed", NULL, true);
				}
			}
		}
		break;
		default:
			proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s' . goto __exit_process_pkt_handshake_response . Unknown auth method\n", (*myds)->sess, (*myds), user);
			//generate_error_packet(true, false, "authentication method not supported", PGSQL_ERROR_CODES::ERRCODE_PROTOCOL_VIOLATION, true);
			break;
		}
	} else {
		// Unreachable in normal flow: an unknown user now has mock==true and enters the branch above
		// (anti-enumeration). Kept as defense-in-depth with a generic, non-revealing failure.
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. Authentication failed (no credential, no mock).\n", (*myds)->sess, (*myds), user);
		generate_error_packet(true, false, "password authentication failed", PGSQL_ERROR_CODES::ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION, true);
	}

	if (ret == EXECUTION_STATE::SUCCESSFUL) {

		(*myds)->DSS = STATE_CLIENT_HANDSHAKE;

		if (userinfo->username) free(userinfo->username);
		if (userinfo->password) free(userinfo->password);

		userinfo->username = strdup((const char*)user);
		// This is the credential the session hands to every backend connection it opens. For a
		// login that spanned a reload it is deliberately the secret the login was verified against,
		// not the newer one: a client that proved knowledge of the old password must not be given a
		// session that works with the new one.
		userinfo->password = strdup((const char*)password);

		std::vector<std::pair<std::string, std::string>> parameters;
		std::vector<std::pair<std::string, std::string>> options_list;

		parameters.reserve((*myds)->myconn->conn_params.connection_parameters.size());

		/* Note: Failure due to an invalid parameter returned by the PostgreSQL server, differs from ProxySQL's behavior.
				 PostgreSQL returns an error during the connection handshake phase, whereas in ProxySQL, the connection succeeds, 
				 but the error is encountered when executing a query. 
				 This is behaviour is intentional, as newer PostgreSQL versions may introduce parameters that ProxySQL is not yet aware of.
		*/
		// New implementation
		for (const auto& [param_name, param_val] : (*myds)->myconn->conn_params.connection_parameters) {
			std::string param_name_lowercase(param_name);
			std::transform(param_name_lowercase.cbegin(), param_name_lowercase.cend(), param_name_lowercase.begin(), ::tolower);

			// check if parameter is part of connection-level parameters
			auto itr = param_name_map.find(param_name_lowercase.c_str());
			if (itr != param_name_map.end()) {

				if (param_name_lowercase.compare("user") == 0 || param_name_lowercase.compare("password") == 0) {
					continue;
				}

				bool is_validation_success = false;
				const Param_Name_Validation* validation = itr->second;

				if (validation != nullptr && validation->accepted_values) {
					const char** accepted_value = validation->accepted_values;
					while (*accepted_value) {
						if (strcmp(param_val.c_str(), *accepted_value) == 0) {
							is_validation_success = true;
							break;
						}
						accepted_value++;
					}
				} else {
					is_validation_success = true;
				}

				if (is_validation_success == false) {
					char* m = NULL;
					char* errmsg = NULL;
					proxy_error("invalid value for parameter \"%s\": \"%s\"\n", param_name.c_str(), param_val.c_str());
					m = (char*)"invalid value for parameter \"%s\": \"%s\"";
					errmsg = (char*)malloc(param_val.length() + param_name.length() + strlen(m));
					snprintf(errmsg, param_val.length() + param_name.length() + strlen(m), m, param_name.c_str(), param_val.c_str());
					generate_error_packet(true, false, errmsg, PGSQL_ERROR_CODES::ERRCODE_INVALID_PARAMETER_VALUE, true);
					free(errmsg);	
					ret = EXECUTION_STATE::FAILED;

					// freeing userinfo->username and userinfo->password to prevent invalid password error generation.
					free(userinfo->username);
					free(userinfo->password);
					userinfo->username = strdup("");
					userinfo->password = strdup("");
					//
					goto __exit_process_pkt_handshake_response;
				}

				if (param_name_lowercase.compare("database") == 0) {
					userinfo->set_dbname(param_val.empty() ? user : param_val.c_str());
				} else if (param_name_lowercase.compare("options") == 0) {
					if (!parse_options(param_val.c_str(), options_list)) {
						generate_error_packet(true, false,
							"invalid value for parameter \"options\"",
							PGSQL_ERROR_CODES::ERRCODE_INVALID_PARAMETER_VALUE, true);
						ret = EXECUTION_STATE::FAILED;
						free(userinfo->username);
						free(userinfo->password);
						userinfo->username = strdup("");
						userinfo->password = strdup("");
						goto __exit_process_pkt_handshake_response;
					}
				}
			} else {
				// session parameters/variables?
				parameters.push_back(std::make_pair(param_name_lowercase, param_val));
			}
		}

		if (userinfo->dbname == nullptr) {
			userinfo->set_dbname(user);
		}

		// Merge options with parameters.  
		// Options are processed first, followed by connection parameters.  
		// If a parameter is specified in both, the connection parameter takes precedence  
		// and overwrites the previosly set value.  
		if (options_list.empty() == false) {
			options_list.reserve(parameters.size() + options_list.size());
			options_list.insert(options_list.end(), std::make_move_iterator(parameters.begin()), std::make_move_iterator(parameters.end()));
			parameters = std::move(options_list);
		}

		// assign default datestyle to current datestyle.
		// This is needed by PgSQL_DateStyle_Util::parse_datestyle
		sess->current_datestyle = PgSQL_DateStyle_Util::parse_datestyle(pgsql_thread___default_variables[PGSQL_DATESTYLE]);

		// application_name is a connection-level parameter, so when it reaches the list below it came
		// from the "options" parameter ("-c application_name=..."), as sent by PGOPTIONS and some
		// drivers. Handle it like the connection parameter instead of as an untracked variable,
		// which would lock the session on its hostgroup. As in PostgreSQL, a value given as a
		// connection parameter takes precedence, and among repeated options the last one wins.
		const bool startup_application_name = (*myds)->myconn->conn_params.get_value(PG_APPLICATION_NAME) != nullptr;
		FrontendKeepaliveValues keepalives {};
		const char* invalid_keepalive = nullptr;

		for (const auto&[param_key, param_val] : parameters) {

			if (param_key == "application_name") {
				if (!startup_application_name)
					(*myds)->myconn->conn_params.set_value("application_name", param_val.c_str());
				continue;
			}

			const auto keepalive = std::find_if(
				std::begin(frontend_keepalive_options), std::end(frontend_keepalive_options),
				[&key = param_key](const FrontendKeepaliveOption& option) { return key == option.name; });
			if (keepalive != std::end(frontend_keepalive_options)) {
				char* normalized = nullptr;
				if (!keepalive->validator.validate(param_val.c_str(), &keepalive->validator.params, sess, &normalized)) {
					invalid_keepalive = keepalive->name;
					break;
				}
				keepalives[keepalive - std::begin(frontend_keepalive_options)] = atoi(normalized);
				free(normalized);
				continue;
			}

			int idx = PGSQL_NAME_LAST_HIGH_WM;
			for (int i = 0; i < PGSQL_NAME_LAST_HIGH_WM; i++) {
				if (i == PGSQL_NAME_LAST_LOW_WM)
					continue;
				// using internal_variable_name because it follows the lowercase naming convention
				if (strcmp(param_key.c_str(), pgsql_tracked_variables[i].internal_variable_name) == 0) {
					idx = i;
					break;
				}
			}

			if (idx != PGSQL_NAME_LAST_HIGH_WM) {
				std::string value_copy = param_val;

				char* transformed_value = nullptr;
				if (pgsql_tracked_variables[idx].validator && pgsql_tracked_variables[idx].validator->validate &&
					(
						*pgsql_tracked_variables[idx].validator->validate)(
							value_copy.c_str(), &pgsql_tracked_variables[idx].validator->params, sess, &transformed_value) == false
					) {
					char* m = NULL;
					char* errmsg = NULL;
					proxy_error("invalid value for parameter \"%s\": \"%s\"\n", pgsql_tracked_variables[idx].set_variable_name, value_copy.c_str());
					m = (char*)"invalid value for parameter \"%s\": \"%s\"";
					errmsg = (char*)malloc(value_copy.length() + strlen(pgsql_tracked_variables[idx].set_variable_name) + strlen(m));
					snprintf(errmsg, value_copy.length() + strlen(pgsql_tracked_variables[idx].set_variable_name) + strlen(m), m, pgsql_tracked_variables[idx].set_variable_name, value_copy.c_str());
					generate_error_packet(true, false, errmsg, PGSQL_ERROR_CODES::ERRCODE_INVALID_PARAMETER_VALUE, true);
					free(errmsg);
					ret = EXECUTION_STATE::FAILED;

					// freeing userinfo->username and userinfo->password to prevent invalid password error generation.
					free(userinfo->username);
					free(userinfo->password);
					userinfo->username = strdup("");
					userinfo->password = strdup("");
					//
					goto __exit_process_pkt_handshake_response;
				}

				if (transformed_value) {
					value_copy = transformed_value;
					free(transformed_value);
				}

				if (idx == PGSQL_DATESTYLE) {
					// get datestyle from connection parameters
					std::string datestyle = value_copy.empty() == false ? value_copy : "";

					if (datestyle.empty()) {
						// No need to validate default DateStyle again; it is already verified in PgSQL_Threads_Handler::set_variable.
						datestyle = pgsql_thread___default_variables[PGSQL_DATESTYLE];
					}
					else {
						PgSQL_DateStyle_t datestyle_parsed = PgSQL_DateStyle_Util::parse_datestyle(datestyle);

						// If DateStyle provided in the connection parameters is incomplete, the missing parts will be taken from the default DateStyle.
						if (datestyle_parsed.format == DATESTYLE_FORMAT_NONE || datestyle_parsed.order == DATESTYLE_ORDER_NONE) {
							PgSQL_DateStyle_t datestyle_default = PgSQL_DateStyle_Util::parse_datestyle(pgsql_thread___default_variables[PGSQL_DATESTYLE]);
							datestyle = PgSQL_DateStyle_Util::datestyle_to_string(datestyle_parsed, datestyle_default);
						}
					}

					assert(datestyle.empty() == false);

					if (pgsql_variables.client_set_value(sess, PGSQL_DATESTYLE, datestyle.c_str(), false)) {
						// change current datestyle
						sess->current_datestyle = PgSQL_DateStyle_Util::parse_datestyle(datestyle);
					}
				} else {
					pgsql_variables.client_set_value(sess, idx, value_copy.c_str(), false);
				}
			} else {
				// parameter provided is not part of the tracked variables. Will lock on hostgroup on next query.
				const char* val_cstr = param_val.c_str();
				proxy_warning("Unrecognized connection parameter. Please report this as a bug for future enhancements:%s:%s\n", param_key.c_str(), val_cstr);
				std::string& untracked = sess->untracked_option_parameters;
				// Append the "[ ]-c <key>=<value>" token in place, avoiding the
				// temporary strings a "-c " + key + "=" + value concatenation creates.
				if (!untracked.empty())
					untracked += ' ';
				untracked += "-c ";
				untracked += param_key;
				untracked += '=';
				// Escaped for the StartupMessage wire form. The libpq path raises this to
				// its own level when it builds the conninfo; storing the conninfo form here
				// instead would reach the native path over-escaped, and the backend would
				// reject it with `invalid value for parameter "<key>": "<truncated>\"`.
				pg_append_escaped_option_value(untracked, val_cstr);
			}
		}

		if (!invalid_keepalive) invalid_keepalive = apply_frontend_keepalives((*myds)->fd, keepalives);
		if (invalid_keepalive) {
			const std::string message = std::string("invalid or unsupported frontend TCP keepalive setting: ") + invalid_keepalive;
			generate_error_packet(true, false, message.c_str(), PGSQL_ERROR_CODES::ERRCODE_INVALID_PARAMETER_VALUE, true);
			// Suppress the generic password failure because a parameter error has already been sent.
			char empty[] = "";
			userinfo->set(empty, empty, nullptr, nullptr);
			ret = EXECUTION_STATE::FAILED;
			goto __exit_process_pkt_handshake_response;
		}

		// fill all crtical variables with default values, if not set by client
		for (int i = 0; i < PGSQL_NAME_LAST_LOW_WM; i++) {
			if (pgsql_variables.client_get_hash(sess, i) != 0)
				continue;
			const char* val = pgsql_thread___default_variables[i];
			pgsql_variables.client_set_value(sess, i, val, false);
		}

		// Only PgSQL sessions have a PostgreSQL behind them to tell.
		(*myds)->myconn->application_name_local =
			sess->session_type != PROXYSQL_SESSION_PGSQL || pgsql_thread___forward_application_name == false;
		// No name is the empty one, as in PostgreSQL: a backend connection starts as "proxysql".
		const char* name = (*myds)->myconn->conn_params.get_value(PG_APPLICATION_NAME);
		pgsql_variables.client_set_value(sess, PGSQL_APPLICATION_NAME, pgsql_clean_application_name(name ? name : ""), false);

		sess->client_myds->myconn->reorder_dynamic_variables_idx();
		sess->client_myds->myconn->copy_pgsql_variables_to_startup_parameters(false);
	}
	else {
		// we always duplicate username and password, or crashes happen
		if (!userinfo->username) // if set already, ignore
			userinfo->username = strdup((const char*)user);
		if (using_password) {
			// A SCRAM login reaches this twice -- once per packet -- so the first allocation has to
			// go before the second one overwrites the pointer.
			if (userinfo->password) free(userinfo->password);
			userinfo->password = strdup((const char*)"");
		}
	}
	userinfo->set(NULL, NULL, NULL, NULL); // just to call compute_hash()

__exit_process_pkt_handshake_response:
	/* PENDING means another packet is coming and it will look the credential up again: keep this
	 * copy rather than free it, so the rest of the login runs on the same secret. Every other
	 * outcome ends the login, so whatever was kept is wiped here -- otherwise a client that stalls
	 * after the first packet, or sends a bad one, leaves a stored secret on the heap until it times
	 * out. The mock exchange is excluded simply because it cannot succeed whatever the next packet
	 * says, so there is nothing worth keeping. Not for safety: a real login holds a copy for the
	 * same window, and scram_state holds key material derived from the same secret either way. */
	(*myds)->clear_pending_auth_secret();
	if (ret == EXECUTION_STATE::PENDING && mock == false) {
		(*myds)->pending_auth_secret = password;
		password = NULL;
	}
	free(pass);
	if (password) {
		OPENSSL_cleanse(password, strlen(password));
		free(password);
		password = NULL;
	}
	if (sha1_pass) {
		free(sha1_pass);
		sha1_pass = NULL;
	}

	if (ret == EXECUTION_STATE::SUCCESSFUL) {
		//ret = verify_user_attributes(__LINE__, __func__, user);
	}
	return ret;
}

bool PgSQL_Protocol::welcome_client() {
	PG_pkt pgpkt(128);

	pgpkt.set_multi_pkt_mode(true);
	pgpkt.write_AuthenticationOk();
	
	if (sess->session_type == PROXYSQL_SESSION_ADMIN)
		pgpkt.write_ParameterStatus("is_superuser", "on"); // only for admin

	const char* application_name = pgsql_variables.client_get_value(sess, PGSQL_APPLICATION_NAME);
	pgpkt.write_ParameterStatus("application_name", application_name);
	sess->note_reported_setting("application_name", application_name);

	/*
	 * PostgreSQL has two possible internal representations for date/time values:
	 *   - 64-bit integers (microsecond precision)
	 *   - floating-point doubles (less precise)
	 *
	 * Since PostgreSQL 10, the floating-point option has been removed and
	 * integer_datetimes is always compiled in and fixed to "on".
	 *
	 * The GUC "integer_datetimes" still exists but is read-only and will
	 * always report "on". In other words, modern PostgreSQL cannot be built
	 * without 64-bit datetime support.
	 */
	pgpkt.write_ParameterStatus("integer_datetimes", "on");

	// using SCRAM_SHA_256_DEFAULT_ITERATIONS value
	pgpkt.write_ParameterStatus("scram_iterations", "4096"); 

	for (unsigned int idx = 0; idx < PGSQL_NAME_LAST_LOW_WM; idx++) {

		if (pgsql_variables.client_get_hash((*myds)->sess, idx) == 0)
			continue;

		const char* val = pgsql_variables.client_get_value(sess, idx);
		if (val) {
			pgpkt.write_ParameterStatus(pgsql_tracked_variables[idx].set_variable_name, val);
			sess->note_reported_setting(pgsql_tracked_variables[idx].set_variable_name, val);
		}
	}

	if (pgsql_thread___server_version)
		pgpkt.write_ParameterStatus("server_version", pgsql_thread___server_version);

	if (pgsql_thread___server_encoding)
		pgpkt.write_ParameterStatus("server_encoding", pgsql_thread___server_encoding);

	// Backend Key Data
	uint8_t backend_key_data[8];
	uint32_t backend_pid = (*myds)->sess->thread_session_id;
	uint32_t cancel_key = -1;
	if (RAND_bytes((unsigned char*)&cancel_key, sizeof(cancel_key)) != 1) {
		proxy_error("RAND_bytes() failed generating PostgreSQL cancel key\n");
		return false;
	}
	(*myds)->sess->cancel_secret_key = cancel_key;

	// we store pid and key in network byte order
	uint32_t net_backend_pid = htonl(backend_pid);
	uint32_t net_cancel_key = htonl(cancel_key);

	memcpy(&backend_key_data[0], &net_backend_pid, sizeof(net_backend_pid));
	memcpy(&backend_key_data[4], &net_cancel_key, sizeof(net_cancel_key));

	pgpkt.write_BackendKeyData(backend_key_data);
	pgpkt.write_ReadyForQuery();
	pgpkt.set_multi_pkt_mode(false);

	auto buff = pgpkt.detach();
	(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	//(*myds)->DSS = STATE_CLIENT_AUTH_OK;
	//(*myds)->sess->status = WAITING_CLIENT_DATA;
	return true;
}

void PgSQL_Protocol::generate_error_packet(bool send, bool ready, const char* msg, PGSQL_ERROR_CODES code, bool fatal, bool track, PtrSize_t* _ptr,
	char txn_state) {
	generate_error_packet(send, ready, msg, PgSQL_Error_Helper::get_error_code(code), fatal, track, _ptr, txn_state);
}

void PgSQL_Protocol::generate_error_packet(bool send, bool ready, const char* msg, const char* sqlstate, bool fatal, bool track, PtrSize_t* _ptr,
	char txn_state) {
	// to avoid memory leak
	assert(send == true || _ptr);
	PgSQL_Data_Stream* ds = myds ? *myds : nullptr;
	// sending needs the data stream to write to
	assert(!send || ds);

	// A FATAL error closes the connection, so it never gets a ReadyForQuery. Neither does an error in a
	// part of an extended-query group ended with a Flush (the client's, or the one ProxySQL adds before a
	// simple Query): the client's Sync, still to come, gets it, or the client reads the next replies one
	// request late.
	if (fatal || (ds && ds->sess && ds->sess->is_extq_flush_segment()))
		ready = false;

	PG_pkt pgpkt{};

	if (ready)
		pgpkt.set_multi_pkt_mode(true);

	pgpkt.write_generic('E', "cscscscsc", 
		'S', fatal ? "FATAL" : "ERROR",
		'V', fatal ? "FATAL" : "ERROR",
		'C', sqlstate, 'M', msg, 0);

	if (ready == true) {
		pgpkt.write_ReadyForQuery(txn_state);
		pgpkt.set_multi_pkt_mode(false);
	}

	auto buff = pgpkt.detach();
	if (send) {
		ds->PSarrayOUT->add((void*)buff.first, buff.second);
		switch (ds->DSS) {
		case STATE_SERVER_HANDSHAKE:
		case STATE_CLIENT_HANDSHAKE:
		// A TLS client is still in STATE_SSL_INIT when its startup packet arrives, because nothing
		// moves the state on until that packet has been accepted. Every error raised while reading
		// it is reported from here, so leaving this state out aborted the whole proxy on anything
		// an encrypted client got wrong in its first packet.
		case STATE_SSL_INIT:
		case STATE_QUERY_SENT_DS:
		case STATE_QUERY_SENT_NET:
		case STATE_ERR:
			ds->DSS = STATE_ERR;
			break;
		case STATE_OK:
			break;
		case STATE_SLEEP:
			if (ds->sess->session_fast_forward) { // see issue #733
				break;
			}
		default:
			// LCOV_EXCL_START
			assert(0);
			// LCOV_EXCL_STOP
		}
	}

	if (_ptr) {
		_ptr->ptr = buff.first;
		_ptr->size = buff.second;
	}

	if (track) {
		if (ds && ds->sess && ds->sess->thread) {
			ds->sess->thread->status_variables.stvar[st_var_generated_pkt_err]++;
		}
	}
}

bool PgSQL_Protocol::scram_handle_client_first(ScramState* scram_state, PgCredentials* user, const unsigned char* data, uint32_t datalen)
{
	char* ibuf;
	char* input;

	scram_reset_error();

	ibuf = (char*)malloc(datalen + 1);
	if (ibuf == NULL)
		return false;
	memcpy(ibuf, data, datalen);
	ibuf[datalen] = '\0';

	input = ibuf;
	proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SCRAM client-first-message = \"%s\"\n", (*myds)->sess, (*myds), user->name, input);
	if (!read_client_first_message(input,
		&scram_state->cbind_flag,
		&scram_state->client_first_message_bare,
		&scram_state->client_nonce,
		(*myds)->auth_method == AUTHENTICATION_METHOD::SASL_SCRAM_SHA_256_PLUS, // PLUS offered
		scram_state->client_cbind_input != NULL)) {                              // PLUS picked
		// The client only gets a generic error. Without this line a channel-binding refusal (a
		// downgrade, a client that cannot bind) cannot be told apart from any other failed login.
		proxy_warning("Client %s:%d , user='%s'. SCRAM client-first-message rejected: %s\n",
			(*myds)->addr.addr, (*myds)->addr.port, user->name, scram_error());
		goto failed;
	}

	if (!user->mock_auth) {
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. stored secret = \"%s\"\n", (*myds)->sess, (*myds), user->name, user->passwd);
		switch (get_password_type(user->passwd)) {
		case PASSWORD_TYPE_MD5:
			proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SCRAM authentication failed: user has MD5 secret\n", (*myds)->sess, (*myds), user->name);
			goto failed;
		case PASSWORD_TYPE_PLAINTEXT:
		case PASSWORD_TYPE_SCRAM_SHA_256:
			break;
		}
	}

	if (!build_server_first_message(scram_state, user->name, user->mock_auth ? NULL : user->passwd))
		goto failed;

	proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SCRAM server-first-message = \"%s\"\n", (*myds)->sess, (*myds), user->name, scram_state->server_first_message);
	{
		PG_pkt pgpkt{};
		pgpkt.write_AuthenticationRequest(PG_PKT_AUTH_SASL_CONT, (const uint8_t*)scram_state->server_first_message, strlen(scram_state->server_first_message));
		auto buff = pgpkt.detach();
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	}

	free(ibuf);
	return true;
failed:
	free(ibuf);
	return false;
}

bool PgSQL_Protocol::scram_handle_client_final(ScramState* scram_state, PgCredentials* user, const unsigned char* data, uint32_t datalen)
{
	char* ibuf;
	char* input;
	const char* client_final_nonce = NULL;
	char* proof = NULL;
	char* server_final_message;

	scram_reset_error();

	ibuf = (char*)malloc(datalen + 1);
	if (ibuf == NULL)
		return false;
	memcpy(ibuf, data, datalen);
	ibuf[datalen] = '\0';

	input = ibuf;
	proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SCRAM client-final-message = \"%s\"\n", (*myds)->sess, (*myds), user->name, input);
	if (!read_client_final_message(scram_state, data, input,
		&client_final_nonce,
		&proof)) {
		// Same as for client-first. A channel-binding mismatch here usually means a TLS middlebox
		// between the client and ProxySQL: the client bound to another certificate.
		proxy_warning("Client %s:%d , user='%s'. SCRAM client-final-message rejected: %s\n",
			(*myds)->addr.addr, (*myds)->addr.port, user->name, scram_error());
		goto failed;
	}

	proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s'. SCRAM client-final-message-without-proof = \"%s\"\n", (*myds)->sess, (*myds),
		user->name, scram_state->client_final_message_without_proof);

	if (!verify_final_nonce(scram_state, client_final_nonce)) {
		proxy_error("Invalid SCRAM response (nonce does not match)\n");
		goto failed;
	}

	if (!verify_client_proof(scram_state, proof)) {
		proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s. Password authentication failed\n", (*myds)->sess, 
			(*myds), user->name);
		goto failed;
	}

	server_final_message = build_server_final_message(scram_state);
	if (!server_final_message)
		goto failed;
	proxy_debug(PROXY_DEBUG_MYSQL_AUTH, 5, "Session=%p , DS=%p , user='%s. SCRAM server-final-message = \"%s\"\n", (*myds)->sess, 
		(*myds), user->name, server_final_message);

	{
		PG_pkt pgpkt{};
		pgpkt.write_AuthenticationRequest(PG_PKT_AUTH_SASL_FIN, (const uint8_t*)server_final_message, strlen(server_final_message));
		auto buff = pgpkt.detach();
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	}

	free(server_final_message);
	free(proof);
	free(ibuf);
	return true;
failed:
	free(proof);
	free(ibuf);
	return false;
}

char* extract_tag_from_query(const char* query) {

	constexpr size_t create_table_len = sizeof("CREATE TABLE AS") - 1;
	constexpr size_t deallocate_all_len = sizeof("DEALLOCATE ALL") - 1;
	constexpr size_t deallocate_prepare_all_len = sizeof("DEALLOCATE PREPARE ALL") - 1;
	constexpr size_t discard_all_len = sizeof("DISCARD ALL") - 1;
	constexpr size_t discard_plans_len = sizeof("DISCARD PLANS") - 1;

	if (query == nullptr) {
		return strdup("");
	}
	size_t qtlen = strlen(query);
	if ((qtlen > create_table_len) && strncasecmp(query, "CREATE TABLE AS", create_table_len) == 0) {
		return strdup("SELECT");
	} else if ((qtlen >= deallocate_all_len) &&
		(strncasecmp(query, "DEALLOCATE ALL", deallocate_all_len) == 0 ||
			strncasecmp(query, "DEALLOCATE PREPARE ALL", deallocate_prepare_all_len) == 0)) {
		return strdup("DEALLOCATE ALL");
	} else if ((qtlen >= discard_all_len) && (strncasecmp(query, "DISCARD ALL", discard_all_len) == 0)) {
		return strdup("DISCARD ALL");
	} else if ((qtlen >= discard_plans_len) && (strncasecmp(query, "DISCARD PLANS", discard_plans_len) == 0)) {
		// Answered locally (handle_DISCARD_command()): PostgreSQL's tag, not the first word
		return strdup("DISCARD PLANS");
	} else {
		qtlen = strcspn(query, " \t\r\n");
		std::string buf(query, qtlen);
		for (char& c : buf) {
			c = std::toupper(c, std::locale::classic());
		}

		return strdup(buf.c_str());
	}
}


bool PgSQL_Protocol::generate_ok_packet(bool send, bool ready, const char* msg, int rows, const char* query, char txn_state, PtrSize_t* _ptr,
	const std::vector<std::pair<std::string, std::string>>& param_status) {
	// to avoid memory leak
	assert(send == true || _ptr);

	// Calculate required buffer size and get tag first
	unsigned int buf_size = 0;
	const char* tag = nullptr;
	char* allocated_tag = nullptr;
	char tmpbuf[128];

	if (query) {
		allocated_tag = extract_tag_from_query(query);
		assert(allocated_tag);
		if (strcmp(allocated_tag, "INSERT") == 0) {
			snprintf(tmpbuf, sizeof(tmpbuf), "%s 0 %d", allocated_tag, rows);
			tag = tmpbuf;
		} else if (strcmp(allocated_tag, "UPDATE") == 0 ||
			strcmp(allocated_tag, "DELETE") == 0 ||
			strcmp(allocated_tag, "MERGE") == 0 ||
			strcmp(allocated_tag, "MOVE") == 0 ||
			strcmp(allocated_tag, "FETCH") == 0 ||
			strcmp(allocated_tag, "COPY") == 0 ||
			strcmp(allocated_tag, "SELECT") == 0) {
			snprintf(tmpbuf, sizeof(tmpbuf), "%s %d", allocated_tag, rows);
			tag = tmpbuf;
		} else {
			tag = allocated_tag;
		}
	} else if (msg) {
		// if no query, but message is provided, use it as tag
		tag = msg;
	}

	if (tag) {
		// CommandComplete: 1 (type) + 4 (length) + strlen(tag) + 1 (null)
		buf_size += 1 + 4 + strlen(tag) + 1;
	}

	// ParameterStatus size
	for (auto& [param_name, param_value] : param_status) {
		// ParameterStatus: 1 (type) + 4 (length) + strlen(name) + 1 + strlen(value) + 1
		buf_size += 1 + 4 + param_name.length() + 1 + param_value.length() + 1;
	}

	// ReadyForQuery size
	if (ready) {
		// ReadyForQuery: 1 (type) + 4 (length) + 1 (status)
		buf_size += 1 + 4 + 1;
	}

	PG_pkt pgpkt(buf_size);

	// Write CommandComplete
	if (tag) {
		pgpkt.put_char('C');
		pgpkt.put_uint32(4 + strlen(tag) + 1);
		pgpkt.put_string(tag);
	}

	if (allocated_tag) {
		free(allocated_tag);
	}

	// Write ParameterStatus messages
	for (auto& [param_name, param_value] : param_status) {
		pgpkt.put_char('S');
		pgpkt.put_uint32(4 + param_name.length() + 1 + param_value.length() + 1);
		pgpkt.put_string(param_name.c_str());
		pgpkt.put_string(param_value.c_str());
		if (sess) sess->note_reported_setting(param_name.c_str(), param_value.c_str());
	}

	// Write ReadyForQuery
	if (ready) {
		pgpkt.put_char('Z');
		pgpkt.put_uint32(5);
		pgpkt.put_char(txn_state);
	}

	auto buff = pgpkt.detach();
	if (send == true) {
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	} else {
		_ptr->ptr = buff.first;
		_ptr->size = buff.second;
	}
	return true;
}

bool PgSQL_Protocol::generate_ready_for_query_packet(bool send, char trx_state, PtrSize_t* _ptr) {
	// to avoid memory leak
	assert(send == true || _ptr);

	PG_pkt pgpkt(8);
	pgpkt.put_char('Z');
	pgpkt.put_uint32(5);
	pgpkt.put_char(trx_state); // transaction state
	auto buff = pgpkt.detach();
	if (send == true) {
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	} else {
		_ptr->ptr = buff.first;
		_ptr->size = buff.second;
	}
	return true;
}

//generate close statement completion packet
bool PgSQL_Protocol::generate_close_completion_packet(bool send, bool ready, char trx_state, PtrSize_t* _ptr) {
	// to avoid memory leak
	assert(send == true || _ptr);
	PG_pkt pgpkt(16);
	pgpkt.put_char('3');
	pgpkt.put_uint32(4);
	if (ready == true) {
		pgpkt.put_char('Z');
		pgpkt.put_uint32(5); // size of the ReadyForQuery packet
		pgpkt.put_char(trx_state); // transaction state
	}
	auto buff = pgpkt.detach();
	if (send == true) {
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	}
	else {
		_ptr->ptr = buff.first;
		_ptr->size = buff.second;
	}
	return true;
}

bool PgSQL_Protocol::generate_bind_completion_packet(bool send, bool ready, char trx_state, PtrSize_t* _ptr) {
	// to avoid memory leak
	assert(send == true || _ptr);
	PG_pkt pgpkt(16);
	pgpkt.put_char('2');
	pgpkt.put_uint32(4);
	if (ready == true) {
		pgpkt.put_char('Z');
		pgpkt.put_uint32(5); // size of the ReadyForQuery packet
		pgpkt.put_char(trx_state); // transaction state
	}
	auto buff = pgpkt.detach();
	if (send == true) {
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	} else {
		_ptr->ptr = buff.first;
		_ptr->size = buff.second;
	}
	return true;
}

bool PgSQL_Protocol::generate_no_data_packet(bool send, PtrSize_t* _ptr) {
	// to avoid memory leak
	assert(send == true || _ptr);
	PG_pkt pgpkt(8);
	pgpkt.put_char('n');
	pgpkt.put_uint32(4); // size of the NoData packet (Fixed 4 bytes)
	auto buff = pgpkt.detach();
	if (send == true) {
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	} else {
		_ptr->ptr = buff.first;
		_ptr->size = buff.second;
	}
	return true;
}

bool PgSQL_Protocol::generate_parse_completion_packet(bool send, bool ready, char trx_state, PtrSize_t* _ptr) {
	// to avoid memory leak
	assert(send == true || _ptr);
	PG_pkt pgpkt(16);
	pgpkt.put_char('1');
	pgpkt.put_uint32(4);
	if (ready == true) {
		pgpkt.put_char('Z');
		pgpkt.put_uint32(5); // size of the ReadyForQuery packet
		pgpkt.put_char(trx_state); // transaction state
	}
	auto buff = pgpkt.detach();
	if (send == true) {
		(*myds)->PSarrayOUT->add((void*)buff.first, buff.second);
	} else {
		_ptr->ptr = buff.first;
		_ptr->size = buff.second;
	}
	return true;
}

unsigned int PgSQL_Protocol::copy_row_description_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result) {
	assert(pg_query_result);
	assert(result);
	
	unsigned int fields_cnt = PQnfields(result);
	unsigned int size = 1 + 4 + 2;
	for (unsigned int i = 0; i < fields_cnt; i++) {
		size += strlen(PQfname(result, i)) + 1 + 18; // null terminator, name, reloid, colnr, oid, typsize, typmod, fmt
	}

	bool alloced_new_buffer = false;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row description. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('T');
	pgpkt.put_uint32(size - 1);
	pgpkt.put_uint16(fields_cnt);

	for (unsigned int i = 0; i < fields_cnt; i++) {
		pgpkt.put_string(PQfname(result, i));
		pgpkt.put_uint32(PQftable(result, i));
		pgpkt.put_uint16(PQftablecol(result, i));
		pgpkt.put_uint32(PQftype(result, i));
		pgpkt.put_uint16(PQfsize(result, i));
		pgpkt.put_uint32(PQfmod(result, i));
		pgpkt.put_uint16(PQfformat(result, i));
	}

	if (send == true) { 
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

//#ifdef DEBUG
//	if (dump_pkt) { __dump_pkt(__func__, _ptr, size); }
//#endif

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	
	pg_query_result->num_fields = fields_cnt;
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_row_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result) {
	assert(pg_query_result);
	assert(result);
	//assert(pg_query_result->num_fields);

	const unsigned int numRows = PQntuples(result);
	unsigned int total_size = 0;
	for (unsigned int i = 0; i < numRows; i++) {
		unsigned int size = 1 + 4 + 2; // 'D', length, field count
		for (unsigned int j = 0; j < pg_query_result->num_fields; j++) {
			size += PQgetlength(result, i, j) + 4; // length, value
		}
		total_size += size;

		bool alloced_new_buffer = false;
		unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

		// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
		if (_ptr == NULL) {
			_ptr = (unsigned char*)l_alloc(size);
			alloced_new_buffer = true;
		}

		PG_pkt pgpkt(_ptr, size);

		pgpkt.put_char('D');
		pgpkt.put_uint32(size - 1);
		pgpkt.put_uint16(pg_query_result->num_fields);
		int column_value_len = 0;
		for (unsigned int j = 0; j < pg_query_result->num_fields; j++) {
			column_value_len = PQgetlength(result, i, j);
			if (column_value_len == 0 && PQgetisnull(result, i, j) == 1) {
				column_value_len = -1; /*0xFFFFFFFF*/
			}
			pgpkt.put_uint32(column_value_len);
			if (column_value_len > 0) {
				pgpkt.put_bytes(PQgetvalue(result, i, j), column_value_len);
			}
		}

		if (send == true) { 
			// not supported
			//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
		}

		pg_query_result->resultset_size += size;

		if (alloced_new_buffer) {
			// we created new buffer
			//pg_query_result->buffer_to_PSarrayOut();
			pg_query_result->PSarrayOUT.add(_ptr, size);
		}

		pg_query_result->pkt_count++;
	}

	pg_query_result->num_rows += numRows;

	return total_size;
}

unsigned int PgSQL_Protocol::copy_command_completion_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result, 
	bool extract_affected_rows) {
	assert(pg_query_result);
	assert(result);

	const char* tag = PQcmdStatus((PGresult*)result);
	if (!tag) assert(0); // for testing it should not be null

	const unsigned int size = strlen(tag) + 1 + 1 + 4; // tag length, null byte, 'C', length, tag
	bool alloced_new_buffer = false;
	
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);
	
	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('C');
	pgpkt.put_uint32(size - 1);
	pgpkt.put_string(tag);

	if (send == true) { 
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;

    // To prevent rows sent from being considered as affected rows,
    // we avoid extracting affected rows for SELECT queries.
	if (extract_affected_rows) {
		const char* extracted_affect_rows = PQcmdTuples(const_cast<PGresult*>(result));
		if (*extracted_affect_rows)
			pg_query_result->affected_rows = strtoull(extracted_affect_rows, NULL, 10);
	}
	return size;
}

unsigned int PgSQL_Protocol::copy_error_notice_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result, bool is_error) {
	assert(pg_query_result);
	assert(result);

	const char* severity = PQresultErrorField(result, PG_DIAG_SEVERITY);
	const char* text = PQresultErrorField(result, PG_DIAG_SEVERITY_NONLOCALIZED);
	const char* sqlstate = PQresultErrorField(result, PG_DIAG_SQLSTATE);
	const char* primary = PQresultErrorField(result, PG_DIAG_MESSAGE_PRIMARY);
	const char* detail = PQresultErrorField(result, PG_DIAG_MESSAGE_DETAIL);
	const char* hint = PQresultErrorField(result, PG_DIAG_MESSAGE_HINT);
	const char* position = PQresultErrorField(result, PG_DIAG_STATEMENT_POSITION);
	const char* internal_position = PQresultErrorField(result, PG_DIAG_INTERNAL_POSITION);
	const char* internal_query = PQresultErrorField(result, PG_DIAG_INTERNAL_QUERY);
	const char* context = PQresultErrorField(result, PG_DIAG_CONTEXT);
	const char* schema_name = PQresultErrorField(result, PG_DIAG_SCHEMA_NAME);
	const char* table_name = PQresultErrorField(result, PG_DIAG_TABLE_NAME);
	const char* column_name = PQresultErrorField(result, PG_DIAG_COLUMN_NAME);
	const char* datatype_name = PQresultErrorField(result, PG_DIAG_DATATYPE_NAME);
	const char* constraint_name = PQresultErrorField(result, PG_DIAG_CONSTRAINT_NAME);
	const char* source_file = PQresultErrorField(result, PG_DIAG_SOURCE_FILE);
	const char* source_line = PQresultErrorField(result, PG_DIAG_SOURCE_LINE);
	const char* source_function = PQresultErrorField(result, PG_DIAG_SOURCE_FUNCTION);

	unsigned int size = 1 + 4 + 1; // 'E', length, null byte

	if (severity) size += strlen(severity) + 1 + 1;
	if (text) size += strlen(text) + 1 + 1;
	if (sqlstate) size += strlen(sqlstate) + 1 + 1;
	if (primary) size += strlen(primary) + 1 + 1;
	if (detail) size += strlen(detail) + 1 + 1;
	if (hint) size += strlen(hint) + 1 + 1;
	if (position) size += strlen(position) + 1 + 1;
	if (internal_position) size += strlen(internal_position) + 1 + 1;
	if (internal_query) size += strlen(internal_query) + 1 + 1;
	if (context) size += strlen(context) + 1 + 1;
	if (schema_name) size += strlen(schema_name) + 1 + 1;
	if (table_name) size += strlen(table_name) + 1 + 1;
	if (column_name) size += strlen(column_name) + 1 + 1;
	if (datatype_name) size += strlen(datatype_name) + 1 + 1;
	if (constraint_name) size += strlen(constraint_name) + 1 + 1;
	if (source_file) size += strlen(source_file) + 1 + 1;
	if (source_line) size += strlen(source_line) + 1 + 1;
	if (source_function) size += strlen(source_function) + 1 + 1;

	bool alloced_new_buffer = false;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);
	
	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char(is_error ? 'E' : 'N');
	pgpkt.put_uint32(size - 1); 
	if (severity) {
		pgpkt.put_char('S');
		pgpkt.put_string(severity);
	}
	if (text) {
		pgpkt.put_char('V');
		pgpkt.put_string(text);
	}
	if (sqlstate) {
		pgpkt.put_char('C');
		pgpkt.put_string(sqlstate);
	}
	if (primary) {
		pgpkt.put_char('M');
		pgpkt.put_string(primary);
	}
	if (detail) {
		pgpkt.put_char('D');
		pgpkt.put_string(detail);
	}
	if (hint) {
		pgpkt.put_char('H');
		pgpkt.put_string(hint);
	}
	if (position) {
		pgpkt.put_char('P');
		pgpkt.put_string(position);
	}
	if (internal_position) {
		pgpkt.put_char('p');
		pgpkt.put_string(internal_position);
	}
	if (internal_query) {
		pgpkt.put_char('q');
		pgpkt.put_string(internal_query);
	}
	if (context) {
		pgpkt.put_char('W');
		pgpkt.put_string(context);
	}
	if (schema_name) {
		pgpkt.put_char('s');
		pgpkt.put_string(schema_name);
	}
	if (table_name) {
		pgpkt.put_char('t');
		pgpkt.put_string(table_name);
	}
	if (column_name) {
		pgpkt.put_char('c');
		pgpkt.put_string(column_name);
	}
	if (datatype_name) {
		pgpkt.put_char('d');
		pgpkt.put_string(datatype_name);
	}
	if (constraint_name) {
		pgpkt.put_char('n');
		pgpkt.put_string(constraint_name);
	}
	if (source_file) {
		pgpkt.put_char('F');
		pgpkt.put_string(source_file);
	}
	if (source_line) {
		pgpkt.put_char('L');
		pgpkt.put_string(source_line);
	}
	if (source_function) {
		pgpkt.put_char('R');
		pgpkt.put_string(source_function);
	}
	pgpkt.put_char('\0');

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}
	
	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_empty_query_response_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result) {
	assert(pg_query_result);
	// we are currently not using result. It is just for future use

	const unsigned int size = 1 + 4; // I, length
	bool alloced_new_buffer = false;

	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('I');
	pgpkt.put_uint32(size - 1);

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_ready_status_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, PGTransactionStatusType txn_status) {
	assert(pg_query_result);

	char txn_state = 'I';
	if (txn_status == PQTRANS_INTRANS)
		txn_state = 'T';
	else if (txn_status == PQTRANS_INERROR)
		txn_state = 'E';

	const unsigned int size = 1 + 4 + 1; // Z, length, I/T/E
	bool alloced_new_buffer = false;

	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('Z');
	pgpkt.put_uint32(size - 1);
	pgpkt.put_char(txn_state);

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_buffer_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PSresult* result) {
	assert(pg_query_result);
	assert(result && result->len && result->data);

	bool alloced_new_buffer = false;

	const unsigned int size = result->len;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	memcpy(_ptr, result->data, size);

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;

	// assuming single-row result
	if (result->id == 'D')
		pg_query_result->num_rows += 1;

	return size;
}

unsigned int PgSQL_Protocol::copy_out_response_start_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, const PGresult* result) {
	assert(pg_query_result);
	assert(result);

	const int fields_cnt = PQnfields(result);
	unsigned int size = 1 + 4 + 1 + 2 + (fields_cnt * 2);

	bool alloced_new_buffer = false;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row description. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);
	pgpkt.put_char('H');
	pgpkt.put_uint32(size - 1);
	pgpkt.put_char(PQbinaryTuples(result) ? 1 : 0);
	pgpkt.put_uint16(fields_cnt);

	for (int i = 0; i < fields_cnt; i++) {
		int format_code = PQfformat(result, i);
		pgpkt.put_uint16(format_code);
	}

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	//#ifdef DEBUG
	//	if (dump_pkt) { __dump_pkt(__func__, _ptr, size); }
	//#endif

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}

	pg_query_result->num_fields = fields_cnt;
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_out_row_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result, 
	const unsigned char* data, unsigned int len) {
	assert(pg_query_result);
	//assert(result);
	assert(pg_query_result->num_fields);

	unsigned int size = 1 + 4 + len; // 'd', length, packet length
		
	bool alloced_new_buffer = false;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('d');
	pgpkt.put_uint32(size - 1);
	pgpkt.put_bytes(data, len);
	
	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;
	pg_query_result->num_rows += 1;
	return size;
}

unsigned int PgSQL_Protocol::copy_out_response_end_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result) {
	assert(pg_query_result);

	const unsigned int size = 1 + 4; // 'c', length
	bool alloced_new_buffer = false;

	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);

	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, size);

	pgpkt.put_char('c');
	pgpkt.put_uint32(size - 1);

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}

	pg_query_result->resultset_size += size;

	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_no_data_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result) {
	assert(pg_query_result);
	const unsigned int size = 1 + 4; // 'n', length
	bool alloced_new_buffer = false;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);
	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}
	PG_pkt pgpkt(_ptr, size);
	pgpkt.put_char('n');
	pgpkt.put_uint32(size - 1); // length
	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}
	pg_query_result->resultset_size += size;
	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_parse_completion_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result) {
	assert(pg_query_result);
	const unsigned int size = 1 + 4; // '1', length
	bool alloced_new_buffer = false;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(size);
	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}
	PG_pkt pgpkt(_ptr, size);
	pgpkt.put_char('1');
	pgpkt.put_uint32(size - 1);
	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size); 
	}
	pg_query_result->resultset_size += size;
	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, size);
	}
	pg_query_result->pkt_count++;
	return size;
}

unsigned int PgSQL_Protocol::copy_describe_completion_to_PgSQL_Query_Result(bool send, PgSQL_Query_Result* pg_query_result,
	const PGresult* result, uint8_t stmt_type) {
	assert(pg_query_result);
	assert(result);

	unsigned int total_size = 0;

	// ----------------- Parameter Description -----------------
	unsigned int param_desc_size = 0;
	int param_types_count = PQnparams(result);
	if (stmt_type == 'S') {
		// Message type (1) + length (4) + param count (2) + OIDs
		param_desc_size = 1 + sizeof(uint32_t) + sizeof(uint16_t) +
			(param_types_count * sizeof(uint32_t));
		
		total_size += param_desc_size;
	}

	// ----------------- Row Description or NoData -----------------
	unsigned int row_desc_size = 0;
	int column_count = PQnfields(result);
	if (column_count > 0) {

		// Base size: type (1) + length (4) + field count (2)
		row_desc_size = 1 + sizeof(uint32_t) + sizeof(uint16_t);

		// Per-column fixed-size fields
		row_desc_size += column_count * (
			sizeof(uint32_t) + // table OID
			sizeof(uint16_t) + // column index
			sizeof(uint32_t) + // type OID
			sizeof(uint16_t) + // column length
			sizeof(uint32_t) + // type modifier
			sizeof(uint16_t)   // format code
			);

		for (int i = 0; i < column_count; i++) {
			const char* col_name = PQfname(result, i);
			// PostgreSQL guarantees col_name is non-null, but be defensive
			row_desc_size += (col_name ? strlen(col_name) : 0) + 1; // NOSONAR : field name + null terminator
		}
		total_size += row_desc_size;
	} else {
		// NoData packet: type (1) + length (4)
		total_size += 1 + sizeof(uint32_t); // NoData packet
	}

	// ----------------- Buffer allocation -----------------
	bool alloced_new_buffer = false;
	unsigned char* _ptr = pg_query_result->buffer_reserve_space(total_size);
	// buffer is not enough to store the new row. Remember we have already pushed data to PSarrayOUT
	if (_ptr == NULL) {
		_ptr = (unsigned char*)l_alloc(total_size);
		alloced_new_buffer = true;
	}

	PG_pkt pgpkt(_ptr, total_size);

	// ----------- Parameter Description ('t') -----------
	if (stmt_type == 'S') {
		pgpkt.put_char('t');
		pgpkt.put_uint32(param_desc_size - 1); /// length field excludes type byte
		// If there are no parameters, we still need to write a zero
		pgpkt.put_uint16(param_types_count); // number of parameters
		for (int i = 0; i < param_types_count; i++) {
			pgpkt.put_uint32(PQparamtype(result, i)); // parameter type OID
		}
	}
	// ----------- Row Description ('T') or NoData ('n') -----------
	if (column_count > 0) {
		pgpkt.put_char('T');
		pgpkt.put_uint32(row_desc_size - 1); // length field excludes type byte
		pgpkt.put_uint16(column_count); // Field count
		for (int i = 0; i < column_count; i++) {
			const char* col_name = PQfname(result, i);
			if (col_name) {
				pgpkt.put_string(col_name); // NOSONAR : field name
			} else {
				pgpkt.put_char('\0'); // NOSONAR : null terminator for empty field name
			}
			pgpkt.put_uint32(PQftable(result, i));   // table OID
			pgpkt.put_uint16(PQftablecol(result, i)); // column index
			pgpkt.put_uint32(PQftype(result, i));     // type OID
			pgpkt.put_uint16(PQfsize(result, i));     // column length
			pgpkt.put_uint32(PQfmod(result, i));      // type modifier
			pgpkt.put_uint16(PQfformat(result, i));   // format code
		}
	} else {
		pgpkt.put_char('n');
		pgpkt.put_uint32(4); // size of the packet, including the type byte
	}

	if (send == true) {
		// not supported
		//(*myds)->PSarrayOUT->add((void*)_ptr, size);
	}
	pg_query_result->resultset_size += total_size;
	if (alloced_new_buffer) {
		// we created new buffer
		//pg_query_result->buffer_to_PSarrayOut();
		pg_query_result->PSarrayOUT.add(_ptr, total_size);
	}
	pg_query_result->pkt_count++;
	return total_size;
}

PgSQL_Query_Result::PgSQL_Query_Result() {
	buffer = NULL;
	proto = NULL;
	myds = NULL;
	conn = NULL;
	transfer_started = false;
	stmt_had_tuple = false;
	buffer_used = 0;
	resultset_size = 0;
	num_fields = 0;
	command_count = 0;
	num_rows = 0;
	pkt_count = 0;
	affected_rows = -1;
	result_packet_type = PGSQL_QUERY_RESULT_NO_DATA;
}

PgSQL_Query_Result::~PgSQL_Query_Result() {
	PtrSize_t pkt;
	while (PSarrayOUT.len) {
		PSarrayOUT.remove_index_fast(0, &pkt);
		l_free(pkt.size, pkt.ptr);
	}

	if (buffer) {
		free(buffer);
		buffer = NULL;
	}
}

void PgSQL_Query_Result::buffer_init() {
	if (buffer == NULL) {
		buffer = (unsigned char*)malloc(PGSQL_RESULTSET_BUFLEN);
	}
	buffer_used = 0;
}

void PgSQL_Query_Result::init(PgSQL_Protocol* _proto, PgSQL_Data_Stream* _myds, PgSQL_Connection* _conn) {
	PROXY_TRACE2();
	proto = _proto;
	conn = _conn;
	myds = _myds;

	if (conn->processing_multi_statement == false)
		transfer_started = false;
	clear();

	if (proto == NULL) {
		return; // this is a mirror
	}
}

unsigned int PgSQL_Query_Result::add_row_description(const PGresult* result) {
	const unsigned int res = proto->copy_row_description_to_PgSQL_Query_Result(false, this, result);
	result_packet_type |= PGSQL_QUERY_RESULT_TUPLE;
	return res;
}

unsigned int PgSQL_Query_Result::add_row(const PGresult* result) {

	return proto->copy_row_to_PgSQL_Query_Result(false,this, result);
}

unsigned int PgSQL_Query_Result::add_row(const PSresult* result) {

	const unsigned int res = proto->copy_buffer_to_PgSQL_Query_Result(false, this, result);
	result_packet_type |= PGSQL_QUERY_RESULT_TUPLE; // temporary
	return res;
}

unsigned int PgSQL_Query_Result::add_copy_out_response_start(const PGresult* result) {
	const unsigned int res = proto->copy_out_response_start_to_PgSQL_Query_Result(false, this, result);
	result_packet_type |= PGSQL_QUERY_RESULT_COPY_OUT;
	return res;
}

unsigned int PgSQL_Query_Result::add_copy_out_row(const void* data, unsigned int len) {
	const unsigned int res = proto->copy_out_row_to_PgSQL_Query_Result(false, this, (const unsigned char*)data, len);
	result_packet_type |= PGSQL_QUERY_RESULT_COPY_OUT;
	return res;
}

unsigned int PgSQL_Query_Result::add_copy_out_response_end() {
	const unsigned int res = proto->copy_out_response_end_to_PgSQL_Query_Result(false, this);
	result_packet_type |= PGSQL_QUERY_RESULT_COPY_OUT;
	return res;
}

unsigned int PgSQL_Query_Result::add_notice(const PGresult* result) {
	const unsigned int res = proto->copy_error_notice_to_PgSQL_Query_Result(false, this, result, false);
	result_packet_type |= PGSQL_QUERY_RESULT_NOTICE;
	return res;
}

unsigned int PgSQL_Query_Result::add_error(const PGresult* result) {
	unsigned int size = 0;

	if (result) {
		size = proto->copy_error_notice_to_PgSQL_Query_Result(false, this, result, true);
		PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, conn->parent->myhgc->hid, conn->parent->address, conn->parent->port, 1907);
	}
	else {
		PtrSize_t pkt;
		if (myds && myds->killed_at) { // see case #750
			if (myds->kill_type == 0) {
				proto->generate_error_packet(false, false, (char*)"Query execution was interrupted, query_timeout exceeded",
					PGSQL_ERROR_CODES::ERRCODE_QUERY_CANCELED, false, false, &pkt);
				PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, conn->parent->myhgc->hid, conn->parent->address, conn->parent->port, 1907);
			} else {
				proto->generate_error_packet(false, false, (char*)"Query execution was interrupted",
					PGSQL_ERROR_CODES::ERRCODE_CONNECTION_FAILURE, false, false, &pkt);
				PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, conn->parent->myhgc->hid, conn->parent->address, conn->parent->port, 1317);
			}
		} else if (conn->is_error_present()) {
			proto->generate_error_packet(false, false, conn->get_error_message().c_str(), conn->get_error_code(), false, false, &pkt);
			PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql, conn->parent->myhgc->hid, conn->parent->address, conn->parent->port, 1907);
		} else {
			assert(0); // should never reach here
		}

		PSarrayOUT.add(pkt.ptr, pkt.size);
		resultset_size += pkt.size;
		size = pkt.size;
	}

	result_packet_type |= PGSQL_QUERY_RESULT_ERROR;
	return size;
}

unsigned int PgSQL_Query_Result::add_empty_query_response(const PGresult* result) {
	const unsigned int bytes = proto->copy_empty_query_response_to_PgSQL_Query_Result(false, this, result);
	result_packet_type |= PGSQL_QUERY_RESULT_EMPTY;
	command_count++;
	return bytes;
}

unsigned int PgSQL_Query_Result::add_ready_status(PGTransactionStatusType txn_status) {
	const unsigned int bytes = proto->copy_ready_status_to_PgSQL_Query_Result(false, this, txn_status);
	buffer_to_PSarrayOut();
	result_packet_type |= PGSQL_QUERY_RESULT_READY;
	return bytes;
}

unsigned int PgSQL_Query_Result::add_native_data_rows(const unsigned char* wire, unsigned int size, unsigned int rows) {
	unsigned char* packet = buffer_reserve_space(size);
	if (packet) {
		memcpy(packet, wire, size);
	} else {
		packet = (unsigned char*)l_alloc(size);
		memcpy(packet, wire, size);
		PSarrayOUT.add(packet, size);
	}
	resultset_size += size;
	pkt_count += rows;
	num_rows += rows;
	result_packet_type |= PGSQL_QUERY_RESULT_TUPLE;
	stmt_had_tuple = true;
	return size;
}

unsigned int PgSQL_Query_Result::add_native_backend_message(char type, const unsigned char* payload, uint32_t payload_len, bool local) {
	if (type == 'S' && local == false && conn && conn->myds && conn->myds->sess &&
		conn->myds->sess->relay_backend_parameter_status(payload, payload_len) == false) {
		// A reset's: the backend's start value. The session reports the client's own at ReadyForQuery.
		conn->native_track_parameter_status(payload, payload_len);
		return 0;
	}
	// Reconstruct the raw client-wire message: type(1) + be32 length(4) + payload.
	// The length field is (payload_len + 4) per the PostgreSQL wire protocol (it
	// counts itself but not the type byte).
	const unsigned int size = 1 + 4 + payload_len;
	const uint32_t wire_len = (uint32_t)(payload_len + 4);

	bool alloced_new_buffer = false;
	unsigned char* _ptr = buffer_reserve_space(size);
	if (_ptr == NULL) {
		// buffer too small for this message (already flushed to PSarrayOUT inside
		// buffer_reserve_space); allocate a standalone packet, same as the libpq
		// copy_* helpers do.
		_ptr = (unsigned char*)l_alloc(size);
		alloced_new_buffer = true;
	}

	// Write header (type + big-endian length) then the payload bytes verbatim.
	_ptr[0] = (unsigned char)type;
	_ptr[1] = (unsigned char)((wire_len >> 24) & 0xff);
	_ptr[2] = (unsigned char)((wire_len >> 16) & 0xff);
	_ptr[3] = (unsigned char)((wire_len >> 8) & 0xff);
	_ptr[4] = (unsigned char)(wire_len & 0xff);
	if (payload_len) {
		memcpy(_ptr + 5, payload, payload_len);
	}

	resultset_size += size;
	if (alloced_new_buffer) {
		PSarrayOUT.add(_ptr, size);
	}
	pkt_count++;

	// Per-message-type side effects / flags. These mirror what the libpq add_*
	// helpers set, but derive everything from the raw payload instead of a PGresult.
	switch (type) {
	case '1': // ParseComplete: bare ack, no payload. See PGSQL_QUERY_RESULT_ACK.
	case '2': // BindComplete: bare ack, no payload. Only reaches here (i.e. is not
	          // suppressed) for a named-portal Bind (native BIND step), whose real
	          // BindComplete is forwarded to the client rather than synthesized. For
	          // every other step the drain suppresses '2' before this call. Marking it
	          // ACK keeps a Flush-terminated named Bind's sole message a non-empty
	          // result so PgSQL_Result_to_PgSQL_wire streams it (mirrors '1'/'n'/'s').
	case '3': // CloseComplete: bare ack, no payload. Only reaches here for a named-
	          // portal Close (native CLOSE_P step), whose real CloseComplete is forwarded
	          // to the client rather than synthesized (unnamed Close is synthesized in the
	          // session and never reaches the backend). Marking it ACK keeps a Flush-
	          // terminated named Close's sole message a non-empty result so
	          // PgSQL_Result_to_PgSQL_wire streams it (mirrors '1'/'2'/'n'/'s'). Task P2.
	case 'n': // NoData (Describe response when the statement returns no rows/columns)
	case 's': // PortalSuspended (Execute response when max_rows cut the result short)
		result_packet_type |= PGSQL_QUERY_RESULT_ACK;
		break;
	case 'T': // RowDescription
		result_packet_type |= PGSQL_QUERY_RESULT_TUPLE;
		stmt_had_tuple = true;
		if (payload_len >= 2) {
			num_fields = ((unsigned int)payload[0] << 8) | (unsigned int)payload[1];
		}
		break;
	case 'D': // DataRow
		result_packet_type |= PGSQL_QUERY_RESULT_TUPLE;
		stmt_had_tuple = true;
		num_rows++;
		break;
	case 'C': { // CommandComplete: payload is a NUL-terminated command tag.
		// Only extract affected rows for a pure command (no tuple data). This
		// mirrors the libpq path, which calls add_command_completion(result, false)
		// — i.e. extract_affected_rows=false — for row-returning results (SELECT,
		// or any query that already emitted RowDescription/DataRow). For those, the
		// trailing number in "SELECT <rows>" is a returned-row count, not affected
		// rows, so we leave affected_rows untouched.
		// The test is per statement (stmt_had_tuple), not per result: a native
		// simple query feeds every statement of a batch into this one result, so
		// the result-wide TUPLE flag set by "SELECT 1" would also hide the count of
		// a later "UPDATE 10" (issue #6435). As on libpq, where each statement gets
		// its own result, the last DML count of the batch wins; counts are not summed.
		const bool had_tuple = stmt_had_tuple;
		stmt_had_tuple = false;
		command_count++;
		result_packet_type |= PGSQL_QUERY_RESULT_COMMAND;
		// Parse the trailing integer of the tag for affected rows. For INSERT the
		// tag is "INSERT <oid> <rows>" (rows is the 2nd/last number); for UPDATE/
		// DELETE/MOVE/FETCH/COPY it is "<verb> <rows>" (rows is the last number).
		if (!had_tuple && payload_len > 0) {
			// Find tag length up to the NUL terminator (defensive: bound by payload_len).
			uint32_t taglen = 0;
			while (taglen < payload_len && payload[taglen] != '\0') taglen++;
			// Unterminated tag: nothing would stop strtoull below reading past the
			// end of the message. -1 leaves the row count unrecorded.
			if (taglen == payload_len) break;
			if (taglen > 0) {
				// Scan back over the trailing run of digits.
				uint32_t end = taglen;
				uint32_t start = end;
				while (start > 0 && payload[start - 1] >= '0' && payload[start - 1] <= '9') start--;
				if (start < end) {
					// We have a trailing number; this is the affected-rows count.
					affected_rows = strtoull((const char*)(payload + start), NULL, 10);
				}
			}
		}
		break;
	}
	case 'I': // EmptyQueryResponse
		command_count++;
		result_packet_type |= PGSQL_QUERY_RESULT_EMPTY;
		stmt_had_tuple = false; // ends the statement, as 'C' does
		break;
	case 'E': // ErrorResponse
		result_packet_type |= PGSQL_QUERY_RESULT_ERROR;
		stmt_had_tuple = false; // a failed statement ends without a 'C'
		if (conn) {
			conn->native_fill_error_from_E(payload, payload_len);
			PgHGM->p_update_pgsql_error_counter(p_pgsql_error_type::proxysql,
				conn->parent->myhgc->hid, conn->parent->address, conn->parent->port, 1907);
		}
		break;
	case 'N': // NoticeResponse
		result_packet_type |= PGSQL_QUERY_RESULT_NOTICE;
		break;
	case 'S': { // ParameterStatus: two C-strings (name\0value\0). Track it.
		if (conn && payload_len > 0) {
			uint32_t i = 0;
			const unsigned char* name = payload;
			while (i < payload_len && payload[i] != '\0') i++;
			if (i < payload_len) {
				std::string pname((const char*)name, (size_t)i);
				i++; // skip NUL
				const unsigned char* value = payload + i;
				uint32_t vstart = i;
				while (i < payload_len && payload[i] != '\0') i++;
				std::string pvalue((const char*)value, (size_t)(i - vstart));
				conn->native_params[pname] = pvalue;
			}
		}
		break;
	}
	case 'H': // CopyOutResponse: bytes forwarded verbatim (stream-through)
		result_packet_type |= PGSQL_QUERY_RESULT_COPY_OUT;
		break;
	case 'd': // CopyData: count as a row for stats parity with the libpq path (copy_out_row_to_PgSQL_Query_Result also increments num_rows)
		num_rows++;
		break;
	case 'c': // CopyDone: no side effect; CommandComplete follows
		break;
	case 'Z': // ReadyForQuery: final message; records txn status and finalizes buffer.
		if (conn && payload_len >= 1) {
			conn->set_ready_for_query_status((char)payload[0]);
		}
		result_packet_type |= PGSQL_QUERY_RESULT_READY;
		stmt_had_tuple = false;
		// Mirror add_ready_status(): flush the in-line buffer into PSarrayOUT so the
		// completed result is wholly in PSarrayOUT (get_resultset asserts buffer_used==0).
		buffer_to_PSarrayOut();
		// NOTE: the session's PgSQL_ExplicitTxnStateMgr (BEGIN/COMMIT/ROLLBACK/
		// SAVEPOINT state) is fed EXACTLY ONCE per query by PgSQL_Session::handler()'s
		// post-RunQuery epilogue (the shared PROCESSING_QUERY / PROCESSING_STMT_EXECUTE
		// rc0 case calls handle_transaction_state()) — for BOTH the libpq and the native
		// path, since native result completion returns through that same handler switch.
		// A call was previously made HERE too (commit e9428cbda, when native completion
		// bypassed the shared handler epilogue). After the native extended-query
		// stmt-pipeline refactor routed native completion back through handler(), this
		// call became a SECOND invocation: the first correctly registered/cleared the
		// txn, the second re-ran start_transaction()/commit() on the now-updated state
		// and tripped its "already/no transaction in progress" warning branch — once per
		// transaction, for simple AND extended-protocol BEGIN/COMMIT alike (the
		// extended case surfaced as pgbench -M prepared's per-COMMIT warning storm).
		// Do NOT call handle_transaction_state() here; handler() owns it.
		break;
	default:
		// Unrecognized message types are streamed through verbatim with no extra side
		// effects. 'A' (NotificationResponse) and 'G'/'W' (CopyInResponse/CopyBothResponse)
		// never reach this function: native_fetch_result_cont() deals with both before
		// calling it, discarding 'A' and answering 'G'/'W' with CopyFail.
		break;
	}

	return size;
}

bool PgSQL_Query_Result::get_resultset(PtrSizeArray* PSarrayFinal) {
	transfer_started = true;
	// Ready packet confirms that the result is complete
	const bool result_complete = (result_packet_type & PGSQL_QUERY_RESULT_READY);
	if (result_complete == true) {
		assert(buffer_used == 0); // we still have data in the buffer
	} else {
		buffer_to_PSarrayOut();
	}

	if (proto) {
		PSarrayFinal->copy_add(&PSarrayOUT, 0, PSarrayOUT.len);
		while (PSarrayOUT.len)
			PSarrayOUT.remove_index(PSarrayOUT.len - 1, NULL);
	}
	if (result_complete) 
		reset(); // reset only if result is complete
	return result_complete;
}

void PgSQL_Query_Result::buffer_to_PSarrayOut() {
	if (buffer_used == 0)
		return;	// exit immediately if the buffer is empty
	if (buffer_used < PGSQL_RESULTSET_BUFLEN / 2) {
		// Keep the accumulation buffer for the next result. Shrinking it with
		// realloc and allocating a replacement churns a large allocation for
		// every small result; the output queue only needs the occupied bytes.
		unsigned char* packet = (unsigned char*)malloc(buffer_used);
		if (packet == nullptr) throw AllocationError{};
		memcpy(packet, buffer, buffer_used);
		PSarrayOUT.add(packet, buffer_used);
	} else {
		// Allocate first so failure leaves the occupied buffer and queue intact.
		unsigned char* replacement = (unsigned char*)malloc(PGSQL_RESULTSET_BUFLEN);
		if (replacement == nullptr) throw AllocationError{};
		// Hand off larger buffers without copying their contents.
		PSarrayOUT.add(buffer, buffer_used);
		buffer = replacement;
	}
	buffer_used = 0;
}

unsigned long long PgSQL_Query_Result::current_size() {
	unsigned long long intsize = 0;
	intsize += sizeof(PgSQL_Query_Result);
	intsize += PGSQL_RESULTSET_BUFLEN; // size of buffer
	if (PSarrayOUT.len == 0)	// see bug #699
		return intsize;
	intsize += sizeof(PtrSizeArray);
	intsize += (PSarrayOUT.size * sizeof(PtrSize_t*));
	unsigned int i;
	for (i = 0; i < PSarrayOUT.len; i++) {
		PtrSize_t* pkt = PSarrayOUT.index(i);
		if (pkt->size > PGSQL_RESULTSET_BUFLEN) {
			intsize += pkt->size;
		}
		else {
			intsize += PGSQL_RESULTSET_BUFLEN;
		}
	}
	return intsize;
}

unsigned int PgSQL_Query_Result::add_command_completion(const PGresult* result, bool extract_affected_rows) {
	const unsigned int bytes = proto->copy_command_completion_to_PgSQL_Query_Result(false, this, result, extract_affected_rows);
	result_packet_type |= PGSQL_QUERY_RESULT_COMMAND;
	command_count++;
	/*if (affected_rows) {
		myds->sess->CurrentQuery.have_affected_rows = true; // if affected rows is set, last_insert_id is set too
		myds->sess->CurrentQuery.affected_rows = affected_rows;
		myds->sess->CurrentQuery.last_insert_id = 0; // not supported
	}*/
	return bytes;
}

unsigned int PgSQL_Query_Result::add_no_data() {
	const unsigned int bytes = proto->copy_no_data_to_PgSQL_Query_Result(false, this);
	//result_packet_type |= PGSQL_QUERY_RESULT_COMMAND;
	return bytes;
}

unsigned int PgSQL_Query_Result::add_parse_completion() {
	const unsigned int bytes = proto->copy_parse_completion_to_PgSQL_Query_Result(false, this);
	result_packet_type |= PGSQL_QUERY_RESULT_COMMAND;
	return bytes;
}

unsigned int PgSQL_Query_Result::add_describe_completion(const PGresult* result, uint8_t stmt_type) {
	const unsigned int bytes = proto->copy_describe_completion_to_PgSQL_Query_Result(false, this, result, stmt_type);
	result_packet_type |= PGSQL_QUERY_RESULT_COMMAND;
	return bytes;
}

unsigned char* PgSQL_Query_Result::buffer_reserve_space(unsigned int size) {
	unsigned char* ret_buffer = NULL;
	if (size <= buffer_available_capacity()) {
		// there is space in the buffer, add the data to it
		ret_buffer = buffer + buffer_used;
		buffer_used += size;
	}
	else {
		// there is no space in the buffer, we flush the buffer and recreate it
		buffer_to_PSarrayOut();
		// now we can check again if there is space in the buffer
		if (size <= buffer_available_capacity()) {
			// there is space in the NEW buffer, add the data to it
			ret_buffer = buffer + buffer_used;
			buffer_used += size;
		}
	}
	return ret_buffer;
}

void PgSQL_Query_Result::reset() {
	resultset_size = 0;
	num_fields = 0;
	command_count = 0;
	num_rows = 0;
	pkt_count = 0;
	affected_rows = -1;
	stmt_had_tuple = false;
	result_packet_type = PGSQL_QUERY_RESULT_NO_DATA;
}

void PgSQL_Query_Result::clear() {
	PtrSize_t pkt;
	while (PSarrayOUT.len) {
		PSarrayOUT.remove_index_fast(0, &pkt);
		l_free(pkt.size, pkt.ptr);
	}
	buffer_init();
	reset();
}
