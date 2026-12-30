#include "../deps/json/json.hpp"
using json = nlohmann::json;
#define PROXYJSON

#include "proxysql.h"
#include "cpp.h"
#include <zlib.h>
#include <zstd.h>
#include <algorithm>
#include <utility>
#include <vector>
#ifndef UNIX_PATH_MAX
#define UNIX_PATH_MAX    108
#endif 

#include "MySQL_PreparedStatement.h"
#include "MySQL_Data_Stream.h"

#include "openssl/x509v3.h"
#include <openssl/crypto.h>

#define RESULTSET_BUFLEN_DS_16K 16000
#define RESULTSET_BUFLEN_DS_1M 1000*1024

extern MySQL_Threads_Handler *GloMTH;

static inline bool use_zstd_compression(const MySQL_Connection* myconn) {
	return myconn && myconn->options.compression_zstd;
}

static int get_zstd_compression_level(const MySQL_Connection* myconn) {
	const int zstd_level = myconn ? myconn->options.zstd_compression_level : 0;
	if (zstd_level > 0 && zstd_level <= ZSTD_maxCLevel()) {
		return zstd_level;
	}
	if (mysql_thread___zstd_compression_level > 0 && mysql_thread___zstd_compression_level <= ZSTD_maxCLevel()) {
		return mysql_thread___zstd_compression_level;
	}
	return ZSTD_CLEVEL_DEFAULT;
}

bool decompress_mysql_payload(
	const MySQL_Connection* myconn, Bytef* dest, uLongf destLen, const unsigned char* source, size_t sourceLen
) {
	if (use_zstd_compression(myconn)) {
		const size_t rc = ZSTD_decompress(dest, destLen, source, sourceLen);
		return !ZSTD_isError(rc) && rc == destLen;
	}

	// GHSA-fvch-fpgq-pwfx: uncompress() updates its length argument in place to
	// the number of bytes actually written. destLen is passed by value here, so
	// we must capture the caller's claimed (pre-compression) length before the
	// call and require the actual decompressed size to match it. Without this
	// check a client can declare a large payload_length in the compressed packet
	// header while sending a zlib stream that inflates to fewer bytes:
	// uncompress() returns Z_OK having written only the smaller amount, leaving
	// the tail of the malloc'd destination buffer uninitialized. The caller then
	// walks the full claimed length, parsing stale heap memory as MySQL packet
	// headers (heap information disclosure). This mirrors the size check the
	// zstd path above already performs.
	const uLongf claimed_len = destLen;
	const int rc = uncompress(dest, &destLen, source, sourceLen);
	return rc == Z_OK && destLen == claimed_len;
}

static bool fallback_to_uncompressed_mysql_payload(
	Bytef* dest, uLongf destLen, unsigned int& datalength, const unsigned char* source, size_t sourceLen,
	const unsigned char* packet
) {
	if (sourceLen > destLen || sourceLen < 3) {
		return false;
	}

	memcpy(dest, source, sourceLen);
	datalength = sourceLen;

	return packet[9] == 0 && packet[8] == 0 && packet[7] == sourceLen;
}

static bool compress_mysql_payload(
	const MySQL_Connection* myconn, Bytef* dest, size_t& destLen, const unsigned char* source, size_t sourceLen
) {
	if (use_zstd_compression(myconn)) {
		const size_t rc = ZSTD_compress(dest, destLen, source, sourceLen, get_zstd_compression_level(myconn));
		if (ZSTD_isError(rc)) {
			return false;
		}
		destLen = rc;
		return true;
	}

	uLongf zlib_dest_len = destLen;
	const int rc = compress2(dest, &zlib_dest_len, source, sourceLen, mysql_thread___protocol_compression_level);
	if (rc != Z_OK) {
		return false;
	}
	destLen = zlib_dest_len;
	return true;
}

#ifdef DEBUG
static void __dump_pkt(const char *func, unsigned char *_ptr, unsigned int len) {

	if (GloVars.global.gdbg==0) return;
	if (GloVars.global.gdbg_lvl[PROXY_DEBUG_PKT_ARRAY].verbosity < 8 ) return;
	unsigned int i;
	fprintf(stderr,"DUMP %d bytes FROM %s\n", len, func);
	for(i = 0; i < len; i++) {
		if(isprint(_ptr[i])) fprintf(stderr,"%c", _ptr[i]); else fprintf(stderr,".");
		if (i>0 && (i%16==15 || i==len-1)) {
			unsigned int j;
			if (i%16!=15) {
				j=15-i%16;
				while (j--) fprintf(stderr," ");
			}
			fprintf(stderr," --- ");
			for (j=(i==len-1 ? ((int)(i/16))*16 : i-15 ) ; j<=i; j++) {
				fprintf(stderr,"%02x ", _ptr[j]);
			}
			fprintf(stderr,"\n");
		}
   }
	fprintf(stderr,"\n\n");
	

}
#endif

#ifdef PROXYSQL31
// Allocate the owned ring. `capacity` is fixed for the life of the queue and
// is only ever raised, once and deliberately, by mysql_queue_grow() below.
// After init, buffer == storage and head == tail == 0: the common case.
#define queue_init(_q,_s) { \
	_q.capacity=_s; \
	_q.size=_s; \
	_q.storage=malloc(_q.capacity); \
	_q.buffer=_q.storage; \
	_q.head=0; \
	_q.tail=0; \
	_q.partial=0; \
	_q.pkt.ptr=NULL; \
	_q.pkt.size=0; \
}

// Destroy the owned ring and any packet still owned by the queue. `buffer` is
// deliberately not freed: when a span is borrowed, buffer points at pkt.ptr
// (or at a PSarrayOUT packet), which is not ours to free a second time.
// pkt.ptr is the queue's responsibility whether it is a staged/compressed
// packet or a borrowed span.
#define queue_destroy(_q) { \
	if (_q.storage) free(_q.storage); \
	_q.storage=NULL; \
	_q.buffer=NULL; \
	if (_q.pkt.ptr) { \
		l_free(_q.pkt.size,_q.pkt.ptr); \
		_q.pkt.ptr=NULL; \
	} \
}
#else
#define queue_init(_q,_s) { \
    _q.size=_s; \
    _q.buffer=malloc(_q.size); \
    _q.head=0; \
    _q.tail=0; \
	_q.partial=0; \
	_q.pkt.ptr=NULL; \
	_q.pkt.size=0; \
}

#define queue_destroy(_q) { \
	if (_q.buffer) free(_q.buffer); \
	_q.buffer=NULL; \
	if (_q.pkt.ptr) { \
		l_free(_q.pkt.size,_q.pkt.ptr); \
		queueOUT.pkt.ptr=NULL; \
	} \
}
#endif // PROXYSQL31

// Compact queued bytes to offset 0. Valid only for queueIN: queueOUT can hold
// a borrowed span (buffer != storage) or a partially staged packet, and moving
// its bytes would invalidate the pointer handed to send().
#define queue_zero(_q) { \
  if (_q.tail != 0) { \
    memcpy(_q.buffer, (unsigned char *)_q.buffer + _q.tail, _q.head - _q.tail); \
  } \
  _q.head-=_q.tail; \
  _q.tail=0; \
}

// Space left in the current span. For a borrowed span head == size, so this is
// 0 and array2buffer() will not try to append to it.
#define queue_available(_q) (_q.size-_q.head)
// Bytes queued in the current span. Non-zero while a borrowed span is in flight.
#define queue_data(_q) (_q.head-_q.tail)

// Consume `_s` bytes from the front of the span. Reaching head means the span is
// fully sent, so both offsets reset to 0. That reset is also how
// release_borrowed_out_span() detects that a borrowed span has drained.
#define queue_r(_q, _s) { \
  _q.tail+=_s; \
  if (_q.tail==_q.head) { \
    _q.head=0; \
    _q.tail=0; \
  } \
}

// Append `_s` bytes at head. Only ever used on an owned ring (buffer == storage).
#define queue_w(_q,_s) (_q.head+=_s)

// Read cursor for send()/SSL_write(); write cursor for array2buffer().
#define queue_r_ptr(_q) ((unsigned char *)_q.buffer+_q.tail)
#define queue_w_ptr(_q) ((unsigned char *)_q.buffer+_q.head)

#ifdef PROXYSQL31
// Raise the owned ring to `capacity`, keeping queued bytes.
//
// This is the only runtime resize in the queue design, and it is one-way: a
// connection that negotiated MySQL compression keeps the larger ring even if it
// later stops compressing (fast-forward, for example). Compression needs it
// because every compressed frame is built into queueOUT.pkt and then copied
// through the ring; a 1 KiB ring would hand the socket dozens of tiny writes
// per frame. Uncompressed connections never come here and stay at 1 KiB.
//
// Called from array2buffer() before generate_compressed_packet(), so any bytes
// already queued (normally the uncompressed auth OK) are compacted to offset 0
// and preserved. A borrowed span is not ring storage: array2buffer() never
// reaches this call while one is active, and the guard below makes that
// invariant explicit. `q.partial` is 0 at every call site because growth only
// happens while reading a new packet.
static bool mysql_queue_grow(queue_t& q, unsigned int capacity) {
	if (q.capacity >= capacity) return true;
	if (q.buffer != q.storage) return false;
	void* grown = malloc(capacity);
	if (grown == nullptr) return false;
	const unsigned int data = q.head - q.tail;
	if (data) {
		memcpy(grown, static_cast<unsigned char*>(q.storage) + q.tail, data);
	}
	free(q.storage);
	q.storage = grown;
	q.buffer = grown;
	q.capacity = capacity;
	q.size = capacity;
	q.head = data;
	q.tail = 0;
	return true;
}
#endif // PROXYSQL31

#define add_to_data_packet_history(_o,_p,_s) if (unlikely(GloVars.global.data_packets_history_size)) { \
	if (static_cast<int>(_o.get_max_size()) != GloVars.global.data_packets_history_size) { \
		_o.set_max_size(GloVars.global.data_packets_history_size); \
	} \
	_o.push(_p,_s);\
}

// memory deallocation responsibility is now transferred to the queue as the buffer is directly assigned to it. 
// if the size of data_packet_history is 0, the memory will be released.
#define add_to_data_packet_history_without_alloc(_o,_p,_s) if (unlikely(GloVars.global.data_packets_history_size)) { \
	if (static_cast<int>(_o.get_max_size()) != GloVars.global.data_packets_history_size) { \
		_o.set_max_size(GloVars.global.data_packets_history_size); \
	} \
	_o.push<false>(_p,_s);\
} else { \
	l_free(_s,_p); \
}
//enum sslstatus { SSLSTATUS_OK, SSLSTATUS_WANT_IO, SSLSTATUS_FAIL};

static enum sslstatus get_sslstatus(SSL* ssl, int n)
{
	// See issue #5792.
	// SSL_get_error() classifies based on the return code + SSL_want() state, not on the
	// thread-local OpenSSL error queue. For SSL_ERROR_NONE / WANT_READ / WANT_WRITE no error is
	// pushed onto the queue, so there is nothing to clear. Only the actual error classifications
	// (ZERO_RETURN / SYSCALL / SSL / default) need the queue drained so the next SSL op on this
	// thread starts clean.
	int err = SSL_get_error(ssl, n);
	switch (err) {
	case SSL_ERROR_NONE:
		return SSLSTATUS_OK;
	case SSL_ERROR_WANT_WRITE:
	case SSL_ERROR_WANT_READ:
		return SSLSTATUS_WANT_IO;
	case SSL_ERROR_ZERO_RETURN:
	case SSL_ERROR_SYSCALL:
	default:
		// drain the queue; any consumer that wanted the details should have read them
		// before returning to this point
		while (ERR_get_error()) { /* discard */ }
		return SSLSTATUS_FAIL;
	}
}


void MySQL_Data_Stream::queue_encrypted_bytes(const char *buf, size_t len)	{
	ssl_write_buf = (char*)realloc(ssl_write_buf, ssl_write_len + len);
	memcpy(ssl_write_buf + ssl_write_len, buf, len);
	ssl_write_len += len;
	//proxy_info("New ssl_write_len size: %u\n", ssl_write_len);
}

static std::unique_ptr<char[]> extract_first_spiffe_uri(const GENERAL_NAMES* alt_names) {
	static constexpr char SPIFFE_PREFIX[] = "spiffe";
	const int alt_name_count = sk_GENERAL_NAME_num(alt_names);

	for (int i = 0; i < alt_name_count; ++i) {
		const GENERAL_NAME* san = sk_GENERAL_NAME_value(alt_names, i);
		if (!san || san->type != GEN_URI || !san->d.uniformResourceIdentifier) continue;

		const ASN1_STRING* uri = san->d.uniformResourceIdentifier;
		const unsigned char* data = ASN1_STRING_get0_data(uri);
		const int length = ASN1_STRING_length(uri);
		if (!data || length < static_cast<int>(sizeof(SPIFFE_PREFIX) - 1)) continue;
		if (memcmp(data, SPIFFE_PREFIX, sizeof(SPIFFE_PREFIX) - 1) != 0) continue;
		if (memchr(data, '\0', length) != nullptr) continue;

		auto value = std::make_unique<char[]>(static_cast<size_t>(length) + 1);
		memcpy(value.get(), data, length);
		value[length] = '\0';
		return value;
	}

	return nullptr;
}

enum sslstatus MySQL_Data_Stream::do_ssl_handshake() {
	char buf[MY_SSL_BUFFER];
	enum sslstatus status;
	int n = SSL_do_handshake(ssl);
	if (n == 1) {
		//proxy_info("SSL handshake completed\n");
		reset_frontend_certificate_evidence();
		X509 *cert = SSL_get_peer_certificate(ssl);
#ifdef PROXYSQL31
		client_cert_present = (cert != nullptr);
		client_cert_verify_result = cert ? SSL_get_verify_result(ssl) : X509_V_OK;
#endif
		if (cert) {
			GENERAL_NAMES *alt_names = (stack_st_GENERAL_NAME *)X509_get_ext_d2i((X509*)cert, NID_subject_alt_name, 0, 0);
			if (alt_names) {
				x509_subject_alt_name = extract_first_spiffe_uri(alt_names);
				sk_GENERAL_NAME_pop_free(alt_names, GENERAL_NAME_free);
			}
			X509_free(cert);
		} else {
			// we currently disable this annoying error
			// in future we can configure this as per user level, specifying if the certificate is mandatory or not
			// see issue #3424
			//proxy_error("X509 error: no required certificate sent by client\n");
		}
		// In case the supplied certificate has a 'SAN'-'URI' identifier
		// starting with 'spiffe', client certificate verification is performed.
		if (x509_subject_alt_name && SSL_get_verify_result(ssl) != X509_V_OK) {
			long rc = SSL_get_verify_result(ssl);
			proxy_error("Disconnecting %s:%d: X509 client SSL certificate verify error: (%ld:%s)\n" , addr.addr, addr.port, rc, X509_verify_cert_error_string(rc));
			return SSLSTATUS_FAIL;
		}
	}
	status = get_sslstatus(ssl, n);
	//proxy_info("SSL status = %d\n", status);
	/* Did SSL request to write bytes? */
	if (status == SSLSTATUS_WANT_IO) {
		//proxy_info("SSL status is WANT_IO %d\n", status);
		do {
			n = BIO_read(wbio_ssl, buf, sizeof(buf));
			//proxy_info("BIO read = %d\n", n);
			if (n > 0) {
				//proxy_info("Queuing %d encrypted bytes\n", n);
				queue_encrypted_bytes(buf, n);
			} else if (!BIO_should_retry(wbio_ssl)) {
				//proxy_info("BIO_should_retry failed\n");
				return SSLSTATUS_FAIL;
			}
		} while (n>0);
	}
	return status;
}

void * MySQL_Data_Stream::operator new(size_t size) {
  return l_alloc(size);
}

void MySQL_Data_Stream::operator delete(void *ptr) {
  l_free(sizeof(MySQL_Data_Stream),ptr);
}

// Constructor
MySQL_Data_Stream::MySQL_Data_Stream() {
	bytes_info.bytes_recv=0;
	bytes_info.bytes_sent=0;
	pkts_recv=0;
	pkts_sent=0;
	client_addr=NULL;

	addr.addr=NULL;
	addr.port=0;
	proxy_addr.addr=NULL;
	proxy_addr.port=0;

	PROXY_info = NULL;

	sess=NULL;
	mysql_real_query.pkt.ptr=NULL;
	mysql_real_query.pkt.size=0;
	mysql_real_query.QueryPtr=NULL;
	mysql_real_query.QuerySize=0;

	query_retries_on_failure=0;
	connect_retries_on_failure=0;
	max_connect_time=0;
	wait_until=0;
	pause_until=0;
	kill_type=0;
	connect_tries=0;
	poll_fds_idx=-1;
	resultset_length=0;
	status=0;
	fd=-1;

	revents = 0;

	PSarrayIN=NULL;
	PSarrayOUT=NULL;
	resultset=NULL;
#ifdef PROXYSQL31
	queue_init(queueIN,QUEUE_IN_DEFAULT_SIZE);
	queue_init(queueOUT,QUEUE_OUT_DEFAULT_SIZE);
#else
	queue_init(queueIN,QUEUE_T_DEFAULT_SIZE);
	queue_init(queueOUT,QUEUE_T_DEFAULT_SIZE);
#endif
	mybe=NULL;
	active=1;
	mypolls=NULL;
	myconn=NULL;	// 20141011
	DSS=STATE_NOT_CONNECTED;
	encrypted=false;
	switching_auth_stage = 0;
	switching_auth_type = AUTH_UNKNOWN_PLUGIN;
	switching_auth_sent = AUTH_UNKNOWN_PLUGIN;
	auth_in_progress = 0;
	passthrough_cleartext = NULL;
	tmp_charset = 0;
	x509_subject_alt_name = nullptr;
#ifdef PROXYSQL31
	client_cert_present=false;
	client_cert_verify_result=X509_V_OK;
	frontend_authenticated_via_spiffe=false;
#endif
	ssl=NULL;
	rbio_ssl = NULL;
	wbio_ssl = NULL;
	ssl_write_len = 0;
	ssl_write_buf = NULL;
	net_failure=false;
#ifdef PROXYSQL31
	queue_out_grow_failed=false;
#endif
	CompPktIN.pkt.ptr=NULL;
	CompPktIN.pkt.size=0;
	CompPktIN.partial=0;
	CompPktIN.hdr_len=0;
	CompPktOUT.pkt.ptr=NULL;
	CompPktOUT.pkt.size=0;
	CompPktOUT.partial=0;
	multi_pkt.ptr=NULL;
	multi_pkt.size=0;
	
	statuses.questions = 0;
	statuses.myconnpoll_get = 0;
	statuses.myconnpoll_put = 0;

	com_field_wild=NULL;
}

// Destructor
MySQL_Data_Stream::~MySQL_Data_Stream() {

	queue_destroy(queueIN);
	queue_destroy(queueOUT);
	if (client_addr) {
		free(client_addr);
		client_addr=NULL;
	}
	if (addr.addr) {
		free(addr.addr);
		addr.addr=NULL;
	}
	if (proxy_addr.addr) {
		free(proxy_addr.addr);
		proxy_addr.addr=NULL;
	}
	if (PROXY_info) {
		delete PROXY_info;
		PROXY_info = NULL;
	}

	free_mysql_real_query();

	if (com_field_wild) {
		free(com_field_wild);
		com_field_wild=NULL;
	}

	if (passthrough_cleartext) {
		// Scrub before free; the cleartext password should
		// not linger in freed heap memory.
		OPENSSL_cleanse(passthrough_cleartext, strlen(passthrough_cleartext));
		free(passthrough_cleartext);
		passthrough_cleartext = NULL;
	}

	proxy_debug(PROXY_DEBUG_NET,1, "Shutdown Data Stream. Session=%p, DataStream=%p\n" , sess, this);
	PtrSize_t pkt;
	if (PSarrayIN) {
		while (PSarrayIN->len) {
			PSarrayIN->remove_index_fast(0,&pkt);
			l_free(pkt.size, pkt.ptr);
		}
		delete PSarrayIN;
	}
	if (PSarrayOUT) {
		while (PSarrayOUT->len) {
			PSarrayOUT->remove_index_fast(0,&pkt);
			l_free(pkt.size, pkt.ptr);
		}
		delete PSarrayOUT;
	}
	if (resultset) {
		while (resultset->len) {
			resultset->remove_index_fast(0,&pkt);
			l_free(pkt.size, pkt.ptr);
		}
	delete resultset;
	}
	/**
	 * @brief Remove data stream from poll set during MySQL_Data_Stream destruction
	 *
	 * This usage pattern demonstrates how ProxySQL_Poll is used during data stream cleanup:
	 * - Removes the data stream entry from the poll set to prevent polling on closed socket
	 * - Uses the stored poll_fds_idx for efficient removal (O(1) operation)
	 * - Called only if mypolls is not NULL (data stream is registered with a poll instance)
	 *
	 * Usage pattern: if (mypolls) mypolls->remove_index_fast(poll_fds_idx)
	 * - mypolls: Check if data stream is registered with a poll instance
	 * - remove_index_fast(poll_fds_idx): Remove by stored index from data stream
	 *
	 * Called during: MySQL_Data_Stream destructor
	 * Purpose: Prevent memory leaks and ensure proper cleanup of poll entries
	 *
	 * Note: Each data stream maintains its poll_fds_idx to track its position in the poll array
	 *       for efficient removal without requiring find_index() lookup.
	 */
	if (mypolls) mypolls->remove_index_fast(poll_fds_idx);


	if (fd>0) {
//	// Changing logic here. The socket should be closed only if it is not a backend
		if (myds_type==MYDS_FRONTEND) {
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess:%p , MYDS:%p , MySQL_Connection %p %s: shutdown socket\n", sess, this, myconn, (myconn ? "not reusable" : "is empty"));
			shut_hard();
		}
	}
	// Commenting the follow line of code and adding an assert. We should ensure that if a myconn exists it should be removed *before*
	if (myds_type==MYDS_BACKEND || myds_type==MYDS_BACKEND_NOT_CONNECTED) {
		assert(myconn==NULL);
	}
	if ( myconn && (myds_type==MYDS_FRONTEND) ) { delete myconn; myconn=NULL; }
	if (encrypted) {
		if (ssl) {
			// NOTE: SSL standard requires a final 'close_notify' alert on socket
			// shutdown. But for avoiding any kind of locking IO waiting for the
			// other part, we perform a 'quiet' shutdown. For more context see
			// MYSQL #29579.
			SSL_set_quiet_shutdown(ssl, 1);
			if (SSL_shutdown(ssl) < 0)
				ERR_clear_error();
		}
		if (ssl) SSL_free(ssl);
	}
	if (multi_pkt.ptr) {
		l_free(multi_pkt.size,multi_pkt.ptr);
		multi_pkt.ptr=NULL;
		multi_pkt.size=0;
	}
	if (CompPktIN.pkt.ptr) {
		l_free(CompPktIN.pkt.size,CompPktIN.pkt.ptr);
		CompPktIN.pkt.ptr=NULL;
		CompPktIN.pkt.size=0;
	}
	if (CompPktOUT.pkt.ptr) {
		l_free(CompPktOUT.pkt.size,CompPktOUT.pkt.ptr);
		CompPktOUT.pkt.ptr=NULL;
		CompPktOUT.pkt.size=0;
	}
	reset_frontend_certificate_evidence();
}

void MySQL_Data_Stream::reset_frontend_certificate_evidence() {
	x509_subject_alt_name.reset();
#ifdef PROXYSQL31
	client_cert_present = false;
	client_cert_verify_result = X509_V_OK;
	frontend_authenticated_via_spiffe = false;
#endif
}

// this function initializes a MySQL_Data_Stream 
void MySQL_Data_Stream::init() {
	if (myds_type!=MYDS_LISTENER) {
		proxy_debug(PROXY_DEBUG_NET,1, "Init Data Stream. Session=%p, DataStream=%p -- type %d\n" , sess, this, myds_type);
		if (PSarrayIN==NULL) PSarrayIN = new PtrSizeArray();
		if (PSarrayOUT==NULL) PSarrayOUT= new PtrSizeArray();
//		if (PSarrayOUTpending==NULL) PSarrayOUTpending= new PtrSizeArray();
		if (resultset==NULL) resultset = new PtrSizeArray();

		if (unlikely(GloVars.global.data_packets_history_size)) {
			data_packets_history_IN.set_max_size(GloVars.global.data_packets_history_size);
			data_packets_history_OUT.set_max_size(GloVars.global.data_packets_history_size);
		}
	}
	if (myds_type!=MYDS_FRONTEND) {
		queue_destroy(queueIN);
		queue_destroy(queueOUT);
	}
}

#ifdef PROXYSQL31
// Recreate a queue that was destroyed, for example when a backend data stream
// is reused for a new connection. A fresh output ring is 1 KiB, so the
// one-time compression failure latch must start clear as well.
void MySQL_Data_Stream::reinit_queues() {
	if (queueIN.storage==NULL)
		queue_init(queueIN,QUEUE_IN_DEFAULT_SIZE);
	if (queueOUT.storage==NULL) {
		queue_init(queueOUT,QUEUE_OUT_DEFAULT_SIZE);
		queue_out_grow_failed=false;
	}
}
#else
void MySQL_Data_Stream::reinit_queues() {
	if (queueIN.buffer==NULL)
		queue_init(queueIN,QUEUE_T_DEFAULT_SIZE);
	if (queueOUT.buffer==NULL)
		queue_init(queueOUT,QUEUE_T_DEFAULT_SIZE);
}
#endif // PROXYSQL31

// this function initializes a MySQL_Data_Stream with arguments
void MySQL_Data_Stream::init(enum MySQL_DS_type _type, MySQL_Session *_sess, int _fd) {
	myds_type=_type;
	if (_type == MYDS_FRONTEND) reset_frontend_certificate_evidence();
	sess=_sess;
	init();
	fd=_fd;
	proxy_debug(PROXY_DEBUG_NET,1, "Initialized Data Stream. Session=%p, DataStream=%p, type=%d, fd=%d, myconn=%p\n" , sess, this, myds_type, fd, myconn);
	//if (myconn==NULL) myconn = new MySQL_Connection();
	if (myconn) myconn->fd=fd;
}

// Soft shutdown of socket : it only deactivate the data stream
// TODO: should check the status of the data stream, and identify if it is safe to reconnect or if the session should be destroyed
void MySQL_Data_Stream::shut_soft() {
	proxy_debug(PROXY_DEBUG_NET, 4, "Shutdown soft fd=%d. Session=%p, DataStream=%p\n", fd, sess, this);
	active=0;
	set_net_failure();
	//if (sess) sess->net_failure=1;
}

// Hard shutdown of socket
void MySQL_Data_Stream::shut_hard() {
	proxy_debug(PROXY_DEBUG_NET, 4, "Shutdown hard fd=%d. Session=%p, DataStream=%p\n", fd, sess, this);
	set_net_failure();
	if (encrypted) {
		// NOTE: SSL standard requires a final 'close_notify' alert on socket
		// shutdown. But for avoiding any kind of locking IO waiting for the
		// other part, we perform a 'quiet' shutdown. For more context see
		// MYSQL #29579.
		SSL_set_quiet_shutdown(ssl, 1);
		if (SSL_shutdown(ssl) < 0)
			ERR_clear_error();
	}
	if (fd >= 0) {
		shutdown(fd, SHUT_RDWR);
		close(fd);
		fd = -1;
	}
}

/**
 * @brief Checks data flow conditions and handles exceptional cases
 *
 * This function performs critical checks on the data flow state of a MySQL data stream connection.
 * It handles two main scenarios:
 * 1. Data present in both input and output queues simultaneously (bidirectional data)
 * 2. Backend connection establishment completion
 *
 * @note For permanent fast-forward sessions (SESSION_FORWARD_TYPE_PERMANENT), bidirectional data
 *       generates a warning but continues operation. All other session types treat this as a fatal error.
 *
 * @warning In non-fast-forward sessions, bidirectional data will trigger:
 *          - Error logging
 *          - Soft shutdown of the connection
 *          - Core dump generation for debugging
 *
 * For backend connections (MYDS_BACKEND) during establishment:
 * - Checks socket error status after a POLLOUT event
 * - On success: Associates socket fd with MySQL_Connection
 * - On error: Performs soft shutdown and logs perror()
 *
 * @see generate_coredump()
 * @see shut_soft()
 */
void MySQL_Data_Stream::check_data_flow() {
	if ( (PSarrayIN->len || queue_data(queueIN) ) && ( PSarrayOUT->len || queue_data(queueOUT) ) ){
		// NOTE: Unexpected-Ping-Handling: Section 1-2
		///////////////////////////////////////////////////////////////////////////////////////////////
		// Implements part-1 of the temporary workaround for the handling of unexpected 'COM_PING' packets
		// received during query processing, while a resultset is yet being streamed to the client. Received
		// 'COM_PING' packets are queued in the form of a counter. This counter is later used to sent the
		// corresponding number of 'OK' packets to the client. This should be ALWAYS done before
		// 'MySQL_Session' transitions back to 'WAITING_CLIENT_DATA'.
		//
		// @note This is a "temporary" solution that should be removed if packet queueing is implemented, since
		// it will make the 'unexp_com_pings' field obsolete.
		///////////////////////////////////////////////////////////////////////////////////////////////
		if (PSarrayIN->len >= 1 && PSarrayIN->pdata[0].size == 5) {
			const uint8_t c = *(static_cast<uint8_t*>(PSarrayIN->pdata[0].ptr) + sizeof(mysql_hdr));

			if (c == _MYSQL_COM_PING && this->sess->status != WAITING_CLIENT_DATA) {
				const string cli_addr { get_client_addr(this->client_addr) };
				proxy_warning(
					"Handling unexpected COM_PING packet   client_addr=\"%s\" sess_status=%d myds_status=%d\n",
					cli_addr.c_str(), this->sess->status, this->DSS
				);

				// Queue the COM_PING for later handling at MySQL_Session level
				this->unexp_com_pings += 1;
				this->sess->thread->status_variables.stvar[st_var_unexpected_com_ping] += 1;

				// Discard the packet before session attempts to handle it
				PtrSize_t pkt {};
				PSarrayIN->remove_index(0, &pkt);
				l_free(pkt.size, pkt.ptr);

				// Return without further checks
				return;
			}
		}
		///////////////////////////////////////////////////////////////////////////////////////////////

		// Client pipelining (#5930): a client may send the next commands while the
		// responses to the previous ones are still being sent to it. This is not a
		// broken data flow: the commands are processed in order by the session.
		if (myds_type == MYDS_FRONTEND && sess && sess->client_myds == this && sess->client_may_pipeline()) {
			return;
		}

		if (sess && sess->status == FAST_FORWARD && sess->session_fast_forward == SESSION_FORWARD_TYPE_PERMANENT) {
			// Permanent fast-forward sessions: log warning but continue
			proxy_warning("Session=%p, DataStream=%p -- Data at both ends of a MySQL data stream: IN <%d bytes %d packets> , OUT <%d bytes %d packets>\n", sess, this, queue_data(queueIN), PSarrayIN->len, queue_data(queueOUT), PSarrayOUT->len);
		} else {
			// All other sessions: treat as fatal error
			proxy_error("Session=%p, DataStream=%p -- Data at both ends of a MySQL data stream: IN <%d bytes %d packets> , OUT <%d bytes %d packets>\n", sess, this, queue_data(queueIN), PSarrayIN->len, queue_data(queueOUT), PSarrayOUT->len);
			shut_soft();
			generate_coredump();
		}
	}
	if ((myds_type==MYDS_BACKEND) && myconn && (myconn->fd==0) && (revents & POLLOUT)) {
		int rc;
		int error;
		socklen_t len = sizeof(error);
		rc=getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len);
		assert(rc==0);
		if (error==0) {
			myconn->fd=fd; // connect succeeded
		} else {
			errno=error;
			perror("check_data_flow");
			shut_soft();
		}
	}
}

int MySQL_Data_Stream::read_from_net() {
	if (myds_type == MYDS_FRONTEND && (revents & POLLERR) && !(revents & POLLIN)) {
		// An error-only event has no POLLIN to drive recv(). Deactivate the
		// frontend now so paused sessions are reaped by the worker too.
		shut_soft();
		return -1;
	}
	if (encrypted) {
		//proxy_info("Entering\n");
	}
	if ( (revents & POLLHUP) && ((revents & POLLIN)==0) ) {
		// Previously this was (revents & POLLHUP) , but now
		// we call shut_soft() only if POLLIN is not set .
		//
		// This means that if we receive data (POLLIN) we process it
		// temporarily ignoring POLLHUP .
		// In this way we can intercept a COM_QUIT executed by the client
		// before closing the socket
		shut_soft();
		return -1;
	}
	// this check was moved after the previous one about POLLHUP,
	// otherwise the previous check was never true
	if ((revents & POLLIN)==0) return 0;

	int r=0;
	int s=queue_available(queueIN);

	if (encrypted == false) {
		if (pkts_recv) {
			r = recv(fd, queue_w_ptr(queueIN), s, 0);
		} else {
			if (queueIN.partial == 0) {
				// we are reading the very first packet
				// to avoid issue with SSL, we will only read the header and eventually the first packet
				r = recv(fd, queue_w_ptr(queueIN), 4, 0);
				if (r == 4) {
					// Check for PROXY protocol before treating as MySQL header
					// PROXY protocol starts with "PROXY " (6 bytes), but we only have 4 bytes here
					// If first 4 bytes are "PROX", don't interpret as MySQL header
					if (strncmp((char *)queueIN.buffer, "PROX", 4) == 0) {
						// PROXY protocol detected - read more data without MySQL header parsing.
						// The rest may not have arrived yet (-1, EAGAIN): only bytes read count.
						const int more = recv(fd, queue_w_ptr(queueIN)+4, s-4, 0);
						if (more > 0) r += more;
					} else {
						// let's try to read a whole packet
						mysql_hdr Hdr;
						memcpy(&Hdr,queueIN.buffer,sizeof(mysql_hdr));
						// GHSA-58ww-865x-grpr: bound the declared packet length by the
						// remaining capacity of queueIN. Without this check an unauthenticated
						// client can drive a heap out-of-bounds write into the fixed-size
						// 32KB input queue by sending an oversized first MySQL packet.
						if (Hdr.pkt_length > (unsigned int)(s - 4)) {
							proxy_error("Oversized first packet from client: pkt_length=%u exceeds queue capacity (%d). Closing fd=%d\n",
								Hdr.pkt_length, s - 4, fd);
							shut_soft();
							return -1;
						}
						// The body may not have arrived yet (-1, EAGAIN): only bytes read count.
						const int more = recv(fd, queue_w_ptr(queueIN)+4, Hdr.pkt_length, 0);
						if (more > 0) r += more;
					}
				}
			} else {
				r = recv(fd, queue_w_ptr(queueIN), s, 0);
			}
		}
	} else { // encrypted == true
		PROXY_TRACE();
		if (s < MY_SSL_BUFFER) {
			return 0;	// no enough space for reads
		}
		char buf[MY_SSL_BUFFER];
		int ssl_recv_bytes = recv(fd, buf, sizeof(buf), 0);
		proxy_debug(PROXY_DEBUG_NET, 7, "Session=%p: recv() read %d bytes. num_write: %lu ,  num_read: %lu\n", sess, ssl_recv_bytes,  BIO_number_written(rbio_ssl) , BIO_number_read(rbio_ssl));

		if (ssl_recv_bytes > 0 || BIO_number_written(rbio_ssl) > BIO_number_read(rbio_ssl)) {
			char buf2[MY_SSL_BUFFER];
			int n2;
			enum sslstatus status;
			char *src = buf;
			int len = ssl_recv_bytes;
			while (len > 0) {
				n2 = BIO_write(rbio_ssl, src, len);
				proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p: write %d bytes into BIO %p, len=%d\n", sess, n2, rbio_ssl, len);

				if (n2 <= 0) {
					shut_soft();
					return -1;
				}
				src += n2;
				len -= n2;
				if (!SSL_is_init_finished(ssl)) {
					proxy_debug(PROXY_DEBUG_NET, 5, "SSL handshake not finished yet   session=%p bytes=%d BIO=%p len=%d\n", sess, n2, rbio_ssl, len);
					if (do_ssl_handshake() == SSLSTATUS_FAIL) {
						proxy_debug(PROXY_DEBUG_NET, 5, "SSL handshake failed   session=%p bytes=%d BIO=%p len=%d\n", sess, n2, rbio_ssl, len);
						shut_soft();
						return -1;
					}
					if (!SSL_is_init_finished(ssl)) {
						proxy_debug(PROXY_DEBUG_NET, 5, "SSL handshake not finished yet   session=%p bytes=%d BIO=%p len=%d\n", sess, n2, rbio_ssl, len);
						return 0;
					}
				} else {
					proxy_debug(PROXY_DEBUG_NET, 5, "SSL handshake finished   session=%p bytes=%d BIO=%p len=%d\n", sess, n2, rbio_ssl, len);
				}
			}
			n2 = SSL_read (ssl, queue_w_ptr(queueIN), s);
			proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p: read %d bytes from BIO %p into a buffer with %d bytes free\n", sess, n2, rbio_ssl, s);
			r = n2;
			status = get_sslstatus(ssl, n2);

			if (status == SSLSTATUS_WANT_IO) {
				do {
					n2 = BIO_read(wbio_ssl, buf2, sizeof(buf2));

					if (n2 > 0) {
          				queue_encrypted_bytes(buf2, n2);
					} else if (!BIO_should_retry(wbio_ssl)) {
						shut_soft();
						return -1;
					}
				} while (n2>0);
			}
			if (status == SSLSTATUS_FAIL) {
				shut_soft();
				return -1;
			}
		} else {
			// Shutdown if we either received the EOF, or operation failed with non-retryable error.
			if (ssl_recv_bytes==0 || (ssl_recv_bytes==-1 && errno != EINTR && errno != EAGAIN)) {
				/*
				 * Fast Forward Grace Close Logic:
				 * When the backend connection closes unexpectedly (EOF) during fast forward mode,
				 * instead of immediately closing the session, we check if there are pending
				 * client output buffers. If so, we initiate a grace period to allow the
				 * buffers to drain before closing the session.
				 *
				 * This prevents data loss in fast forward scenarios where ProxySQL forwards
				 * packets without buffering, and the backend closes before all data is sent.
				 */
				if (myds_type == MYDS_BACKEND && sess && sess->session_fast_forward && ssl_recv_bytes==0) {
					if (PSarrayIN->len > 0 || sess->client_myds->PSarrayOUT->len > 0 || queue_data(sess->client_myds->queueOUT) > 0) {
						if (sess->backend_closed_in_fast_forward == false) {
							sess->backend_closed_in_fast_forward = true;
							sess->fast_forward_grace_start_time = sess->thread->curtime;
							sess->client_myds->defer_close_due_to_fast_forward = true;
						}
					}
				}
				proxy_debug(PROXY_DEBUG_NET, 5, "Received EOF, shutting down soft socket -- Session=%p, Datastream=%p", sess, this);
				shut_soft();
				return -1;
			}
			r = ssl_recv_bytes;
		}
	}

	proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p: read %d bytes from fd %d into a buffer of %d bytes free\n", sess, r, fd, s);

	if (r < 1) {
		if (encrypted==false) {
			int myds_errno=errno;
			if (r==0 || (r==-1 && myds_errno != EINTR && myds_errno != EAGAIN)) {
				/*
				 * Fast Forward Grace Close Logic:
				 * Similar check for non-encrypted connections when backend closes with EOF.
				 */
				if (myds_type == MYDS_BACKEND && sess && sess->session_fast_forward && r==0) {
					if (PSarrayIN->len > 0 || sess->client_myds->PSarrayOUT->len > 0 || queue_data(sess->client_myds->queueOUT) > 0) {
						if (sess->backend_closed_in_fast_forward == false) {
							sess->backend_closed_in_fast_forward = true;
							sess->fast_forward_grace_start_time = sess->thread->curtime;
							sess->client_myds->defer_close_due_to_fast_forward = true;
						}
					}
				}
				shut_soft();
			}
		} else {
			int ssl_ret=SSL_get_error(ssl, r);
			proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p, Datastream=%p -- session_id: %u , SSL_get_error(): %d , errno: %d\n", sess, this, sess->thread_session_id, ssl_ret, errno);
			const int st = ERR_get_error();
			if (
				(ssl_ret == SSL_ERROR_SYSCALL) &&
				(
					(errno == EINTR || errno == EAGAIN)
					|| (st == 0)
				)
			) {
				// the read was interrupted, do nothing
				proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p, Datastream=%p -- SSL_get_error() is SSL_ERROR_SYSCALL, errno: %d, ERR_get_error=%d\n", sess, this, errno, st);
			} else {
				if (r==0) { // we couldn't read any data
					if (revents & POLLIN) {
						// If revents is holding either POLLIN, or POLLIN and POLLHUP, but 'recv()' returns 0,
						// reading no data, the socket has been already closed by the peer. Due to this we can
						// ignore POLLHUP in this check, since we should reach here ONLY if POLLIN was set.
						proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p, Datastream=%p -- shutdown soft\n", sess, this);
						shut_soft();
					}
				}
				if (ssl_ret!=SSL_ERROR_WANT_READ && ssl_ret!=SSL_ERROR_WANT_WRITE) shut_soft();
				// it seems we end in shut_soft() anyway
			}
		}
		if ( (revents & POLLHUP) ) {
			// this is a final check
			// Only if the amount of data read is 0 or less, then we check POLLHUP
			/*
			 * Fast Forward Grace Close Logic:
			 * Handle POLLHUP event similarly, initiating grace close if buffers are pending.
			 */
			if (myds_type == MYDS_BACKEND && sess && sess->session_fast_forward) {
				if (PSarrayIN->len > 0 || sess->client_myds->PSarrayOUT->len > 0 || queue_data(sess->client_myds->queueOUT) > 0) {
					if (sess->backend_closed_in_fast_forward == false) {
						sess->backend_closed_in_fast_forward = true;
						sess->fast_forward_grace_start_time = sess->thread->curtime;
						sess->client_myds->defer_close_due_to_fast_forward = true;
					}
				}
			}
			proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p, Datastream=%p -- shutdown soft. revents=%d , bytes read = %d", sess, this, revents, r);
			shut_soft();
		}
	} else {
		queue_w(queueIN,r);
		bytes_info.bytes_recv+=r;
		/**
	 * @brief Update receive timestamp in ProxySQL_Poll for activity tracking
	 *
	 * This usage pattern demonstrates how ProxySQL_Poll is used for activity monitoring:
	 * - Updates the last receive timestamp in the poll entry for timeout management
	 * - Called after successful data reception to track connection activity
	 * - Uses the stored poll_fds_idx for direct array access (O(1) operation)
	 *
	 * Usage pattern: if (mypolls) mypolls->last_recv[poll_fds_idx] = sess->thread->curtime
	 * - mypolls: Check if data stream is registered with a poll instance
	 * - last_recv[poll_fds_idx]: Update the receive timestamp for this data stream
	 * - sess->thread->curtime: Current timestamp from the thread
	 *
	 * Called during: After receiving data on the data stream
	 * Purpose: Enable timeout management and connection activity monitoring
	 *
	 * Note: This timestamp is used by the idle connection timeout system to detect
	 *       inactive connections that should be closed.
	 */
		if (mypolls) mypolls->last_recv[poll_fds_idx]=sess->thread->curtime;
	}
	return r;
}

#ifdef PROXYSQL31
// Finish a borrowed output span, if one is active and fully sent.
//
// array2buffer() borrows a packet when the ring is empty and the packet is
// larger than the ring: queueOUT.buffer points at queueOUT.pkt.ptr and the whole
// packet is one span. send()/SSL_write() advances tail. queue_r() resets both
// offsets to 0 only when the last byte has been accepted, which is the signal
// used here. Until then the packet must stay alive and buffer must keep
// pointing at it; this function is the single place that returns the queue to
// its owned ring.
//
// Ownership: a borrowed packet came from PSarrayOUT (uncompressed) or from
// generate_compressed_packet() (compressed) and is owned by the queue from the
// borrow until this release. Once fully accepted, record it in the optional
// data packet history, which also frees it when history is disabled, then
// restore the owned ring. Must not run before the span is drained, or send()
// would read freed memory.
static void release_borrowed_out_span(MySQL_Data_Stream* ds) {
	queue_t& q = ds->queueOUT;
	if (q.buffer == q.storage) return;	// nothing borrowed
	if (q.head != 0 || q.tail != 0) return;	// span still in flight
	if (q.pkt.ptr) {
		add_to_data_packet_history_without_alloc(ds->data_packets_history_OUT, q.pkt.ptr, q.pkt.size);
		q.pkt.ptr = NULL;
		q.pkt.size = 0;
	}
	q.buffer = q.storage;
	q.size = q.capacity;
	q.partial = 0;
}
#endif // PROXYSQL31

int MySQL_Data_Stream::write_to_net() {
    int bytes_io=0;
	int s = queue_data(queueOUT);
	int n;
	if (encrypted) {
		//proxy_info("Data in write buffer: %d bytes\n", s);
	}
	if (s==0) {
		if (encrypted == false) {
			return 0;
		}
		if (ssl_write_len == 0 && BIO_number_written(wbio_ssl) == BIO_number_read(wbio_ssl)) {
			return 0;
		}
	}
	//VALGRIND_DISABLE_ERROR_REPORTING;
	// splitting the ternary operation in IF condition for better readability 
	if (encrypted) {
#ifdef PROXYSQL31
		// A borrowed span can be a whole oversized packet: encrypt it in chunks (see ssl_write_chunk).
		bytes_io = SSL_write (ssl, queue_r_ptr(queueOUT), s > ssl_write_chunk ? ssl_write_chunk : s);
#else
		bytes_io = SSL_write (ssl, queue_r_ptr(queueOUT), s);
#endif // PROXYSQL31
		//proxy_info("Used SSL_write to write %d bytes\n", bytes_io);
		proxy_debug(PROXY_DEBUG_NET, 7, "Session=%p, Datastream=%p: SSL_write() wrote %d bytes . queueOUT before: %u\n", sess, this, bytes_io, queue_data(queueOUT));
		if (ssl_write_len || BIO_number_written(wbio_ssl) > BIO_number_read(wbio_ssl)) {
			//proxy_info("ssl_write_len = %d , num_write = %d , num_read = %d\n", ssl_write_len , wbio_ssl->num_write , wbio_ssl->num_read);
			char buf[MY_SSL_BUFFER];
			do {
				n = BIO_read(wbio_ssl, buf, sizeof(buf));
				proxy_debug(PROXY_DEBUG_NET, 7, "Session=%p, Datastream=%p: BIO_read() read %d bytes\n", sess, this, n);
				//proxy_info("BIO read = %d\n", n);
				if (n > 0) {
					//proxy_info("Setting %d byte in queue encrypted\n", n);
					queue_encrypted_bytes(buf, n);
				}
        		else if (!BIO_should_retry(wbio_ssl)) {
					//proxy_info("BIO_should_retry failed\n");
					shut_soft();
					return -1;
				}
			} while (n>0);
		}
		proxy_debug(PROXY_DEBUG_NET, 7, "Session=%p, Datastream=%p: current ssl_write_len is %lu bytes\n", sess, this, ssl_write_len);
		if (ssl_write_len) {
			n = write(fd, ssl_write_buf, ssl_write_len);
			proxy_debug(PROXY_DEBUG_NET, 7, "Session=%p, Datastream=%p: write() wrote %d bytes in FD %d\n", sess, this, n, fd);
			//proxy_info("Calling write() on SSL: %d\n", n);
			if (n>0) {
				if ((size_t)n < ssl_write_len) {
					memmove(ssl_write_buf, ssl_write_buf+n, ssl_write_len-n);
				}
				ssl_write_len -= n;
				if (ssl_write_len) {
					ssl_write_buf = (char*)realloc(ssl_write_buf, ssl_write_len);
				} else {
					free(ssl_write_buf);
					ssl_write_buf = NULL;
				}
				//proxy_info("new ssl_write_len: %u\n", ssl_write_len);
				//if (ssl_write_len) {
    			//	return n; // stop here
				//} else {
				//	rc = n; // and continue
				//}
				//bytes_io += n;
  			} else {
				int myds_errno=errno;
				if (n==0 || (n==-1 && myds_errno != EINTR && myds_errno != EAGAIN)) {
					shut_soft();
					return 0;
				}
				// SSL_write() may already have accepted bytes_io plaintext bytes.
				// EAGAIN/EINTR only defer the ciphertext flush: keep ssl_write_buf
				// pending, but reach the common queue/counter accounting below.
				// Returning here would encrypt and send the same plaintext again.
			}
		}
	} else {
#ifdef __APPLE__
		bytes_io = send(fd, queue_r_ptr(queueOUT), s, 0);
#else
		bytes_io = send(fd, queue_r_ptr(queueOUT), s, MSG_NOSIGNAL);
#endif
		proxy_debug(PROXY_DEBUG_NET, 7, "Session=%p, Datastream=%p: send() wrote %d bytes in FD %d\n", sess, this, bytes_io, fd);
	}
	if (encrypted) {
		//proxy_info("bytes_io: %d\n", bytes_io);
	}
	//VALGRIND_ENABLE_ERROR_REPORTING;
	if (bytes_io < 0) {
		if (encrypted==false)	{
#ifdef PROXYSQL31
            // POLLOUT is a readiness snapshot, not reserved send capacity.
            // A preceding write can fill the socket; preserve the output and
            // retry on the next writable event, as in the PostgreSQL path.
            if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
                shut_soft();
#else
			if (poll_fds_idx < 0 || !mypolls || (mypolls->fds[poll_fds_idx].revents & POLLOUT)) {
				shut_soft();
			}
#endif
		} else {
			int ssl_ret=SSL_get_error(ssl, bytes_io);
			if (ssl_ret!=SSL_ERROR_WANT_READ && ssl_ret!=SSL_ERROR_WANT_WRITE) shut_soft();
		}
	} else {
		queue_r(queueOUT, bytes_io);
#ifdef PROXYSQL31
		release_borrowed_out_span(this);
#endif

		/**
		 * @brief Update send timestamp in ProxySQL_Poll for activity tracking
		 *
		 * This usage pattern demonstrates how ProxySQL_Poll is used for activity monitoring:
		 * - Updates the last send timestamp in the poll entry for timeout management
		 * - Called after successful data transmission to track connection activity
		 * - Uses the stored poll_fds_idx for direct array access (O(1) operation)
		 *
		 * Usage pattern: if (mypolls) mypolls->last_sent[poll_fds_idx] = sess->thread->curtime
		 * - mypolls: Check if data stream is registered with a poll instance
		 * - last_sent[poll_fds_idx]: Update the send timestamp for this data stream
		 * - sess->thread->curtime: Current timestamp from the thread
		 *
		 * Called during: After sending data on the data stream
		 * Purpose: Enable timeout management and connection activity monitoring
		 *
		 * Note: This timestamp is used by the idle connection timeout system to detect
		 *       inactive connections that should be closed.
		 */
		if (mypolls) mypolls->last_sent[poll_fds_idx]=sess->thread->curtime;
		bytes_info.bytes_sent+=bytes_io;
	}
	if (bytes_io > 0) {
		if (myds_type == MYDS_FRONTEND) {
			if (sess) {
				if (sess->thread) {
					sess->thread->status_variables.stvar[st_var_queries_frontends_bytes_sent] += bytes_io;
				}
			}
		}
	}
	return bytes_io;
}

// True when the client still has output to send. This covers all three
// states of the send path:
//   - queue_data(queueOUT): bytes queued in the ring, or a borrowed span that
//     is still in flight (head > tail);
//   - queueOUT.partial: a packet that is still being copied into the ring. Once
//     the ring drains, queue_data() is 0 but the rest of the packet is still
//     pending, so callers must not treat the client as idle;
//   - PSarrayOUT->len: packets not staged yet.
bool MySQL_Data_Stream::available_data_out() {
	int buflen=queue_data(queueOUT);
#ifdef PROXYSQL31
	if (buflen || queueOUT.partial || PSarrayOUT->len) {
#else
	if (buflen || PSarrayOUT->len) {
#endif
		return true;
	}
	return false;
}

void MySQL_Data_Stream::remove_pollout() {
	if (!mypolls || poll_fds_idx < 0) return;
	struct pollfd *_pollfd;
	_pollfd=&mypolls->fds[poll_fds_idx];
	_pollfd->events = 0;
}

void MySQL_Data_Stream::set_pollout() {
	if (!mypolls || poll_fds_idx < 0) return;
	struct pollfd *_pollfd;
	_pollfd=&mypolls->fds[poll_fds_idx];
	if (DSS > STATE_MARIADB_BEGIN && DSS < STATE_MARIADB_END) {
		_pollfd->events = myconn->wait_events;
	} else {
		_pollfd->events = POLLIN;
		if (myds_type == MYDS_BACKEND && sess && sess->session_fast_forward && sess->backend_closed_in_fast_forward == true) {
			/*
			 * Fast Forward Grace Close Logic:
			 * During the grace period after backend closure, we manage polling to avoid busy-waiting.
			 * If POLLIN is set, poll() will return immediately since the socket is closed,
			 * causing the thread to spin. To prevent this, we clear POLLIN during the grace period
			 * and rely on timeouts to eventually close the session.
			 */
			// this is a fast forward session where the backend connection was already closed
			// if we set POLLIN : the thread will spin on poll() until the socket is closed
			// if we do not set POLLIN : we won't be able to timeout
			if (sess->thread->curtime - sess->fast_forward_grace_start_time < (unsigned long long)mysql_thread___fast_forward_grace_close_ms * 1000) {
				// for the reason listed above, we remove POLLIN unless the timeout has reached
				_pollfd->events = 0;
			}
		}
		if (myds_type == MYDS_FRONTEND && PSarrayIN->len && sess && sess->client_myds == this && sess->client_pkts_must_be_deferred()) {
			// Client pipelining (#5930): packets received while a command is in
			// flight are queued in PSarrayIN until the session is back to
			// WAITING_CLIENT_DATA. Stop reading from the client while some are
			// queued, so a client that keeps sending cannot make the queue grow
			// unboundedly: the data stays in the kernel buffers and TCP flow control
			// applies, as with a MySQL server that reads the next command only after
			// it has answered the previous one. Reading resumes once the queued
			// packets have been processed.
			_pollfd->events = 0;
		}
		if (myds_type == MYDS_FRONTEND && PSarrayOUT->len && sess && sess->client_myds == this && sess->client_may_pipeline()) {
			// Client pipelining (#5930): check_data_flow() no longer disconnects a
			// client that sends new commands while the responses to the previous
			// ones are still queued, so a client that never reads its responses
			// would make PSarrayOUT grow without limit (each locally answered
			// command, e.g. COM_PING, appends a packet). Stop reading from the
			// client while the pending output is above the limit at which the
			// frontend is considered slow for backend reads (see
			// Base_Thread::set_backend_to_be_skipped_if_frontend_is_slow(), same
			// estimate): its commands stay in the kernel buffers and TCP flow
			// control applies, as with a MySQL server whose writes block. Output
			// mostly accumulates here while the socket send buffer is full, so a
			// client that reads its responses, pipelining or not, is not affected.
			// (A single read of many pipelined commands can also cross the limit
			// briefly; reading then pauses only until those responses are sent.) Reading
			// resumes as soon as the client drains its responses: POLLOUT stays armed
			// (below) because PSarrayOUT is not empty.
			const uint64_t buffered_data =
				(static_cast<uint64_t>(PSarrayOUT->len) + resultset->len) * RESULTSET_BUFLEN;
			if (buffered_data > 4 * static_cast<uint64_t>(mysql_thread___threshold_resultset_size)) {
				_pollfd->events = 0;
			}
		}
		//if (PSarrayOUT->len || available_data_out() || queueOUT.partial || (encrypted && !SSL_is_init_finished(ssl))) {
		if (PSarrayOUT->len || available_data_out() || queueOUT.partial) {
			_pollfd->events |= POLLOUT;
		}
		if (encrypted) {
			if (ssl_write_len || BIO_number_written(wbio_ssl) > BIO_number_read(wbio_ssl)) {
				_pollfd->events |= POLLOUT;
			} else {
				if (!SSL_is_init_finished(ssl)) {
					//proxy_info("SSL_is_init_finished NOT completed\n");
					if (do_ssl_handshake() == SSLSTATUS_FAIL) {
						//proxy_info("SSL_is_init_finished failed!!\n");
						shut_soft();
						return;
					}
					if (!SSL_is_init_finished(ssl)) {
						//proxy_info("SSL_is_init_finished yet NOT completed\n");
						return;
					}
					_pollfd->events |= POLLOUT;
				} else {
					//proxy_info("SSL_is_init_finished completed\n");
				}
			}
		}
	}
	proxy_debug(PROXY_DEBUG_NET,1,"Session=%p, DataStream=%p -- Setting poll events %d for FD %d , DSS=%d , myconn=%p\n", sess, this, _pollfd->events , fd, DSS, myconn);
}

int MySQL_Data_Stream::write_to_net_poll() {
	int rc=0;
	if (active==0) return rc;
/*
	if (encrypted && !SSL_is_init_finished(ssl)) {
		int ret = SSL_do_handshake(ssl);
		int ret2;
		if (ret != 1) {
			//ERR_print_errors_fp(stderr);
			ret2 = SSL_get_error(ssl, ret);
			fprintf(stderr,"%d\n",ret2);
		}
		return 0;
	}
*/
	if (encrypted) {
		if (!SSL_is_init_finished(ssl)) {
			//proxy_info("SSL_is_init_finished completed: NO!\n");
					if (do_ssl_handshake() == SSLSTATUS_FAIL) {
						//proxy_info("SSL_is_init_finished failed!!\n");
						shut_soft();
						return -1;
					}
		} else {
			//proxy_info("SSL_is_init_finished completed: YES\n");
		}
/*
		if (!SSL_is_init_finished(ssl)) {
			proxy_info("SSL_is_init_finished completed: NO!\n");
			if (fd>0 && sess->session_type == PROXYSQL_SESSION_MYSQL) {
				set_pollout();
				return 0;
			}
		}
*/
		//proxy_info("ssl_write_len: %u\n", ssl_write_len);
		if (ssl_write_len) {
			int n = write(fd, ssl_write_buf, ssl_write_len);
			//proxy_info("Calling write() on SSL: %d\n", n);
			if (n>0) {
				if ((size_t)n < ssl_write_len) {
					memmove(ssl_write_buf, ssl_write_buf+n, ssl_write_len-n);
				}
				ssl_write_len -= n;
				if (ssl_write_len) {
					ssl_write_buf = (char*)realloc(ssl_write_buf, ssl_write_len);
				} else {
					free(ssl_write_buf);
					ssl_write_buf = NULL;
				}
				//proxy_info("new ssl_write_len: %u\n", ssl_write_len);
				if (ssl_write_len) {
    				return n; // stop here
				} else {
					rc = n; // and continue
				}
  			} else {
				int myds_errno=errno;
				if (n==0 || (n==-1 && myds_errno != EINTR && myds_errno != EAGAIN)) {
					shut_soft();
					return 0;
				} else {
					return -1;
				}
			}
		}
	}
	proxy_debug(PROXY_DEBUG_NET,1,"Session=%p, DataStream=%p --\n", sess, this);
	bool call_write_to_net = false;
	if (queue_data(queueOUT)) {
		call_write_to_net = true;
	}
	if (call_write_to_net == false) {
		if (encrypted) {
			if (ssl_write_len || BIO_number_written(wbio_ssl) > BIO_number_read(wbio_ssl)) {
				call_write_to_net = true;
			}
		}
	}
	if (call_write_to_net) {
		if (sess->session_type == PROXYSQL_SESSION_MYSQL) {
#ifndef PROXYSQL31
			if (poll_fds_idx > -1) {
#endif
			if (net_failure==false)
				rc += write_to_net();
#ifndef PROXYSQL31
			}
#endif
		} else {
			rc += write_to_net();
		}
	}
	if (fd>0 && sess->session_type == PROXYSQL_SESSION_MYSQL) {
		// PROXYSQL_SESSION_MYSQL is a requirement, because it uses threads pool
		// the other session types do not
		set_pollout();
	}
	return rc;
}

int MySQL_Data_Stream::read_pkts() {
	int rc=0;
	int r=0;
	while((r=buffer2array())) rc+=r;
	return rc;
}

int MySQL_Data_Stream::buffer2array() {
	int ret=0;
	bool fast_mode=sess->session_fast_forward;
	{
		unsigned long s = queue_data(queueIN);
		if (s==0) return ret;
		if ((queueIN.pkt.size==0) && s<sizeof(mysql_hdr)) {
			queue_zero(queueIN);
		}
	}

	if (fast_mode) {
		if (pkts_recv==0) { pkts_recv=1; }
		queueIN.pkt.size=queue_data(queueIN);
		ret=queueIN.pkt.size;
		if (ret >= RESULTSET_BUFLEN_DS_16K) {
			// legacy approach
			queueIN.pkt.ptr=l_alloc(queueIN.pkt.size);
			memcpy(queueIN.pkt.ptr, queue_r_ptr(queueIN) , queueIN.pkt.size);
			queue_r(queueIN, queueIN.pkt.size);
			PSarrayIN->add(queueIN.pkt.ptr,queueIN.pkt.size);
			add_to_data_packet_history(data_packets_history_IN,queueIN.pkt.ptr,queueIN.pkt.size);
			queueIN.pkt.ptr = NULL;
		} else {
			if (PSarrayIN->len == 0) {
				// it is empty, create a new block
				// we allocate RESULTSET_BUFLEN_DS_16K instead of queueIN.pkt.size
				// the block may be used later
				queueIN.pkt.ptr=l_alloc(RESULTSET_BUFLEN_DS_16K);
				memcpy(queueIN.pkt.ptr, queue_r_ptr(queueIN) , queueIN.pkt.size);
				queue_r(queueIN, queueIN.pkt.size);
				PSarrayIN->add(queueIN.pkt.ptr,queueIN.pkt.size);
				add_to_data_packet_history(data_packets_history_IN,queueIN.pkt.ptr,queueIN.pkt.size);
				queueIN.pkt.ptr = NULL;
			} else {
				// get a pointer to the last entry in PSarrayIN
				PtrSize_t *last_pkt = PSarrayIN->index(PSarrayIN->len - 1);
				if ((last_pkt->size + queueIN.pkt.size) > RESULTSET_BUFLEN_DS_16K) {
					// there is not enough space, create a new block
					// we allocate RESULTSET_BUFLEN_DS_16K instead of queueIN.pkt.size
					// the block may be used later
					queueIN.pkt.ptr=l_alloc(RESULTSET_BUFLEN_DS_16K);
					memcpy(queueIN.pkt.ptr, queue_r_ptr(queueIN) , queueIN.pkt.size);
					queue_r(queueIN, queueIN.pkt.size);
					PSarrayIN->add(queueIN.pkt.ptr,queueIN.pkt.size);
					add_to_data_packet_history(data_packets_history_IN,queueIN.pkt.ptr,queueIN.pkt.size);
					queueIN.pkt.ptr = NULL;
				} else {
					// we append the packet at the end of the previous packet
					memcpy((char *)last_pkt->ptr+last_pkt->size, queue_r_ptr(queueIN) , queueIN.pkt.size);
					last_pkt->size += queueIN.pkt.size;
					queue_r(queueIN, queueIN.pkt.size);

				}
			}
		}
		queueIN.pkt.size=0;
		return ret;
	}

	if (myconn->get_status(STATUS_MYSQL_CONNECTION_COMPRESSION)==true) {
		if ((queueIN.pkt.size==0) && queue_data(queueIN)>=7) {
			proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . Reading the header of a new compressed packet\n", sess);
 			memcpy(&queueIN.hdr,queue_r_ptr(queueIN), sizeof(mysql_hdr));
			queue_r(queueIN,sizeof(mysql_hdr));
			pkt_sid=queueIN.hdr.pkt_id;
			queueIN.pkt.size=queueIN.hdr.pkt_length+sizeof(mysql_hdr)+3;
			queueIN.pkt.ptr=l_alloc(queueIN.pkt.size);
			memcpy(queueIN.pkt.ptr, &queueIN.hdr, sizeof(mysql_hdr)); // immediately copy the header into the packet
			memcpy((unsigned char *)queueIN.pkt.ptr+sizeof(mysql_hdr), queue_r_ptr(queueIN), 3); // copy 3 bytes, the length of the uncompressed payload
			queue_r(queueIN,3);
			queueIN.partial=7;
			mysql_hdr *_hdr;
			_hdr=(mysql_hdr *)queueIN.pkt.ptr;
			myconn->compression_pkt_id=_hdr->pkt_id;
			ret+=7;
		}
	} else {

		if ((queueIN.pkt.size==0) && queue_data(queueIN)>=sizeof(mysql_hdr)) {
			// The first bytes of a PROXY header, split by the network before the 8 bytes checked
			// below: wait for the rest instead of reading "PROX" as a MySQL packet header. No
			// first packet starts with "PROX": its sequence id would be 'X'.
			if (
				pkts_recv==0 && queueIN.tail == 0 && queueIN.head < 8
				&& memcmp(queueIN.buffer, "PROXY ", std::min<size_t>(queueIN.head, 6)) == 0
			) {
				return 0;
			}
			// check if this is a PROXY protocol packet
			if (
				pkts_recv==0 && // checks if no packets have been received yet
				queueIN.tail == 0 && // checks if the input queue (`queueIN`) was never rotated . This check is redundant
				queueIN.head > 7 && // ensures that there are at least 8 bytes in the input buffer (`queueIN.buffer`)
									// This is because the PROXY protocol signature (`PROXY`) is 5 bytes long, and we need at least 3 more bytes to check for the `\r\n` delimiter.
				strncmp((char *)queueIN.buffer,"PROXY ",6) == 0 // checks if the first 6 bytes of the buffer match the "PROXY " string, indicating a potential PROXY protocol packet
			) {
				bool found_delimiter = false;
				size_t b = 0;
				const char *ptr = (char *)queueIN.buffer;
				// This loop iterates through the buffer, starting from the 8th byte (index 7) until the end of the buffer (index `queueIN.head - 1`).
				// The loop continues as long as the delimiter hasn't been found (`found_delimiter == false`)
				// the loop looks for \r\n , the delimiter of the PROXY packet
				for (size_t i = 7; found_delimiter == false && i < queueIN.head - 1; i++) {
					if (
						ptr[i] == '\r'
						&&
						ptr[i+1] == '\n'
					) {
						found_delimiter = true;
						b = i+2;
					}
				}
				if (found_delimiter) {
/*
					// we could return a packet, but it is actually better to handle it here
					queueIN.pkt.size = b;
					queueIN.pkt.ptr=l_alloc(queueIN.pkt.size);
					memcpy(queueIN.pkt.ptr, queueIN.buffer, b);
					PSarrayIN->add(queueIN.pkt.ptr,queueIN.pkt.size);
					add_to_data_packet_history(data_packets_history_IN,queueIN.pkt.ptr,queueIN.pkt.size);
*/
					// we move forward the internal pointer.
					// note that parseProxyProtocolHeader() will read from the beginning of the buffer
					queue_r(queueIN, b);

					bool accept_proxy = false; // by default, we do not accept a PROXY header
					const char * proxy_protocol_networks = mysql_thread___proxy_protocol_networks;

					ProxyProtocolInfo ppi;
					if (strcmp(proxy_protocol_networks,"*") == 0) { // all networks are accepted
						accept_proxy = true;
					} else {
						if (client_addr) {
							if (ppi.is_client_in_any_subnet(client_addr, proxy_protocol_networks) == true) {
								accept_proxy = true;
							}
						}
					}
					if (accept_proxy == true) {
						if (ppi.parseProxyProtocolHeader((const char *)queueIN.buffer, b)) {
							PROXY_info = new ProxyProtocolInfo(ppi);
							// we take a copy of old address/port
							if (addr.addr) {
								snprintf(PROXY_info->proxy_address, sizeof(PROXY_info->proxy_address), "%s", addr.addr);
								free(addr.addr);
							}
							PROXY_info->proxy_port = addr.port;
							// we override old address/port
							addr.addr = strdup(PROXY_info->source_address);
							addr.port = PROXY_info->source_port;
						} else if (ppi.header_was_unknown) {
							// GHSA-gw94-85m2-x8v2: PP1 UNKNOWN frame.
							// Per HAProxy spec the receiver MUST ignore
							// any address fields that follow UNKNOWN, so
							// addr.addr stays pointing at the real TCP
							// peer. We still record that we observed a
							// PROXY header so audit/log code can see the
							// frame was present, and we populate
							// proxy_address/proxy_port from the real TCP
							// peer (mirroring what the TCP4/TCP6 branch
							// does) so JSON serialization reports the
							// upstream LB consistently across all branches.
							PROXY_info = new ProxyProtocolInfo(ppi);
							if (addr.addr) {
								snprintf(PROXY_info->proxy_address, sizeof(PROXY_info->proxy_address), "%s", addr.addr);
							}
							PROXY_info->proxy_port = addr.port;
							if (addr.addr) {
								proxy_info("Ignoring PROXY UNKNOWN header from IP %s; using real TCP peer as client address\n", addr.addr);
							}
						} else {
							// A trusted peer sent a line that is not a valid PROXY header: the client
							// it speaks for is unknown. The connection is closed, as the PROXY protocol
							// requires, instead of going on as if the load balancer were the client:
							// client_addr rules, logs and auditing would all see the wrong address.
							proxy_warning("Malformed PROXY header from IP %s . Closing connection\n", addr.addr ? addr.addr : "");
							if (sess) {
								sess->set_unhealthy();
							}
							// Nothing that follows the header in the buffer is turned into a packet.
							return 0;
						}
					} else { // the PROXY header was not accepted
						if (addr.addr) {
							proxy_warning("Skipping PROXY header from IP %s because not matching mysql-proxy_protocol_networks. Skipping PROXY header\n", addr.addr);
						}
					}


					pkts_recv++;
					queueIN.pkt.size=0;
					queueIN.pkt.ptr=NULL;
					return b;
				} else if (queue_data(queueIN) < PROXY_V1_MAX_HEADER_LEN) {
					// No CRLF yet, but the line can still be a valid header: the network split
					// it, and the rest arrives with the next read. The bytes stay in queueIN.
					return 0;
				} else {
					// No CRLF within the longest valid header: not a PROXY header. Set the
					// connection unhealthy, this will cause the session to be destroyed.
					proxy_warning("PROXY header from IP %s has no CRLF within %zu bytes. Closing connection\n",
						addr.addr ? addr.addr : "", PROXY_V1_MAX_HEADER_LEN);
					if (sess) {
						sess->set_unhealthy();
					}
				}
				return 0; // we always return
			}
			proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . Reading the header of a new packet\n", sess);
			memcpy(&queueIN.hdr,queue_r_ptr(queueIN),sizeof(mysql_hdr));
			pkt_sid=queueIN.hdr.pkt_id;
			queue_r(queueIN,sizeof(mysql_hdr));
			queueIN.pkt.size=queueIN.hdr.pkt_length+sizeof(mysql_hdr);
			queueIN.pkt.ptr=l_alloc(queueIN.pkt.size);
			memcpy(queueIN.pkt.ptr, &queueIN.hdr, sizeof(mysql_hdr)); // immediately copy the header into the packet
			queueIN.partial=sizeof(mysql_hdr);
			ret+=sizeof(mysql_hdr);
		}
	}
	if ((queueIN.pkt.size>0) && queue_data(queueIN)) {
		int b= ( queue_data(queueIN) > (queueIN.pkt.size - queueIN.partial) ? (queueIN.pkt.size - queueIN.partial) : queue_data(queueIN) );
		proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . Copied %d bytes into packet\n", sess, b);
		memcpy((unsigned char *)queueIN.pkt.ptr + queueIN.partial, queue_r_ptr(queueIN),b);
		queue_r(queueIN,b);
		queueIN.partial+=b;
//		if (queueIN.partial == 80) {
//			proxy_info("Breakpoint\n");
//		}
		ret+=b;
	}
	if ((queueIN.pkt.size>0) && (queueIN.pkt.size==queueIN.partial) ) {
		if (myconn->get_status(STATUS_MYSQL_CONNECTION_COMPRESSION)==true) {
			Bytef *dest = NULL;
			uLongf destLen;
			proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . Copied the whole compressed packet\n", sess);
			unsigned int progress=0;
			unsigned int datalength;
			unsigned int payload_length=0;
			unsigned char *u;
			u=(unsigned char *)queueIN.pkt.ptr;
			payload_length=*(u+6);
			payload_length=payload_length*256+*(u+5);
			payload_length=payload_length*256+*(u+4);
			unsigned char *_ptr=(unsigned char *)queueIN.pkt.ptr+7;
			
			if (payload_length) {
				// the payload is compressed
				destLen=payload_length;
				//dest=(Bytef *)l_alloc(destLen);
				dest=(Bytef *)malloc(destLen);
				const bool decompressed = decompress_mysql_payload(myconn, dest, destLen, _ptr, queueIN.pkt.size-7);
				if (!decompressed) {
					// for some reason, uncompress failed
					// accoding to debugging on #1410 , it seems some library may send uncompress data claiming it is compressed
					// we try to assume it is not compressed, and we do some sanity check
					if (!fallback_to_uncompressed_mysql_payload(dest, destLen, datalength, _ptr, queueIN.pkt.size-7, u)) {
						proxy_error("Unable to uncompress a compressed packet\n");
						shut_soft();
						return ret;
					}
				} else {
					datalength=payload_length;
				}
				// change _ptr to the new buffer
				_ptr=dest;
			} else {
				// the payload is not compressed
				datalength=queueIN.pkt.size-7;
			}
			while (progress<datalength) {
				if (CompPktIN.partial==0) {
					// The compressed protocol is a byte stream: an inner packet header can be split
					// across compressed frames. Keep the bytes available and complete the header
					// with the next frame, instead of reading past the payload (GHSA-qg2m-q3ch-cg9v).
					const unsigned int hdr_missing = sizeof(mysql_hdr) - CompPktIN.hdr_len;
					if ((datalength-progress) < hdr_missing) {
						memcpy(CompPktIN.hdr + CompPktIN.hdr_len, _ptr+progress, (datalength-progress));
						CompPktIN.hdr_len+=(datalength-progress);
						progress=datalength; // we reached the end
						continue;
					}
					memcpy(CompPktIN.hdr + CompPktIN.hdr_len, _ptr+progress, hdr_missing);
					progress+=hdr_missing;
					CompPktIN.hdr_len=0;
					mysql_hdr _a;
					memcpy(&_a,CompPktIN.hdr,sizeof(mysql_hdr));
					CompPktIN.pkt.size=_a.pkt_length+sizeof(mysql_hdr);
					CompPktIN.pkt.ptr=(unsigned char *)l_alloc(CompPktIN.pkt.size);
					memcpy(CompPktIN.pkt.ptr, CompPktIN.hdr, sizeof(mysql_hdr));
					if ((datalength-progress) >= _a.pkt_length) {
						// we can copy the whole packet
						memcpy((char *)CompPktIN.pkt.ptr + sizeof(mysql_hdr), _ptr+progress, _a.pkt_length);
						CompPktIN.partial=0; // stays 0
						progress+=_a.pkt_length;
						PSarrayIN->add(CompPktIN.pkt.ptr, CompPktIN.pkt.size);
						CompPktIN.pkt.ptr=NULL; // sanity
					} else {
						// not enough data for the whole packet
						memcpy((char *)CompPktIN.pkt.ptr + sizeof(mysql_hdr), _ptr+progress, (datalength-progress));
						CompPktIN.partial=sizeof(mysql_hdr)+(datalength-progress);
						progress=datalength; // we reached the end
					}
				} else {
					if ((datalength-progress) >= (CompPktIN.pkt.size-CompPktIN.partial)) {
						// we can copy till the end of the packet
						memcpy((char *)CompPktIN.pkt.ptr + CompPktIN.partial , _ptr+progress, CompPktIN.pkt.size - CompPktIN.partial);
						// 'progress' is required to be updated with the actual copied size to the target packet. This
						// is, taking into account the already copied data, 'CompPktIN.partial', otherwise, in case of
						// split packets, we could jump over the remaining unprocessed data.
						progress+= CompPktIN.pkt.size - CompPktIN.partial;
						PSarrayIN->add(CompPktIN.pkt.ptr, CompPktIN.pkt.size);
						// Reset partial after full packet datalength has been processed
						CompPktIN.partial=0;
						CompPktIN.pkt.ptr=NULL; // sanity
					} else {
						// not enough data for the whole packet
						memcpy((char *)CompPktIN.pkt.ptr + CompPktIN.partial , _ptr+progress , (datalength-progress));
						CompPktIN.partial+=(datalength-progress);
						progress=datalength; // we reached the end
					}
				}
			}
			if (payload_length) {
				//l_free(destLen,dest);
				free(dest);
			}
			l_free(queueIN.pkt.size,queueIN.pkt.ptr);
			pkts_recv++;
			queueIN.pkt.size=0;
			queueIN.pkt.ptr=NULL;
		} else {
			PSarrayIN->add(queueIN.pkt.ptr,queueIN.pkt.size);
			add_to_data_packet_history(data_packets_history_IN,queueIN.pkt.ptr,queueIN.pkt.size);
			pkts_recv++;
			queueIN.pkt.size=0;
			queueIN.pkt.ptr=NULL;
		}
	}
	return ret;
}


void MySQL_Data_Stream::generate_compressed_packet() {
#define MAX_COMPRESSED_PACKET_SIZE	10*1024*1024
	unsigned int total_size=0;
	unsigned int i=0;
	PtrSize_t *p=NULL;
	while (i<PSarrayOUT->len && total_size<MAX_COMPRESSED_PACKET_SIZE) {
		p=PSarrayOUT->index(i);
		total_size+=p->size;
		i++;
	}
	if (i>=2) {
		// we successfully read at least 2 packets
		if (total_size>MAX_COMPRESSED_PACKET_SIZE) {
			// total_size is too big, we remove the last packet read
			total_size-=p->size;
		}
	}
	if (total_size <= MAX_COMPRESSED_PACKET_SIZE) {
		// this worked in the past . it applies for small packets
		uLong sourceLen=total_size;
		Bytef *source=(Bytef *)l_alloc(total_size);
		size_t destLen=use_zstd_compression(myconn) ? ZSTD_compressBound(total_size) : total_size*120/100+12;
		Bytef *dest=(Bytef *)malloc(destLen);
		i=0;
		total_size=0;
		while (total_size<sourceLen) {
			PtrSize_t p2;
			PSarrayOUT->remove_index(0,&p2);
			memcpy(source+total_size,p2.ptr,p2.size);
			total_size+=p2.size;
			l_free(p2.size,p2.ptr);
		}
		const bool compressed = compress_mysql_payload(myconn, dest, destLen, source, sourceLen);
		assert(compressed);
		l_free(total_size, source);
		queueOUT.pkt.size=destLen+7;
		queueOUT.pkt.ptr=l_alloc(queueOUT.pkt.size);
		mysql_hdr hdr;
		hdr.pkt_length=destLen;
		hdr.pkt_id=++myconn->compression_pkt_id;
		memcpy((unsigned char *)queueOUT.pkt.ptr,&hdr,sizeof(mysql_hdr));
		hdr.pkt_length=total_size;
		memcpy((unsigned char *)queueOUT.pkt.ptr+4,&hdr,3);
		memcpy((unsigned char *)queueOUT.pkt.ptr+7,dest,destLen);
		free(dest);
	} else {
		// if we reach here, it means we have one single packet larger than MAX_COMPRESSED_PACKET_SIZE.
		// A slab can hold several MySQL packets (e.g. a binary row larger than
		// 16MB), so it can be of any size. Both lengths in a compressed packet
		// header are 3 bytes: split the slab in chunks of at most
		// MAX_COMPRESSED_PACKET_SIZE bytes, each sent as its own compressed packet.
		PtrSize_t p2;
		PSarrayOUT->remove_index(0,&p2);

		std::vector<std::pair<Bytef *, size_t>> frames;
		size_t frames_size=0;
		for (size_t offset=0; offset<p2.size; ) {
			const size_t len=std::min<size_t>(p2.size-offset, MAX_COMPRESSED_PACKET_SIZE);
			size_t destLen=use_zstd_compression(myconn) ? ZSTD_compressBound(len) : len*120/100+12;
			Bytef *dest=(Bytef *)malloc(destLen+7);
			const bool compressed = compress_mysql_payload(myconn, dest+7, destLen, (const unsigned char *)p2.ptr+offset, len);
			assert(compressed);
			mysql_hdr hdr;
			hdr.pkt_length=destLen;
			hdr.pkt_id=++myconn->compression_pkt_id;
			memcpy(dest,&hdr,sizeof(mysql_hdr));
			hdr.pkt_length=len;
			memcpy((char *)dest+sizeof(mysql_hdr),&hdr,3);
			frames.emplace_back(dest, destLen+7);
			frames_size+=destLen+7;
			offset+=len;
		}

		queueOUT.pkt.size=frames_size;
		queueOUT.pkt.ptr=l_alloc(queueOUT.pkt.size);
		size_t copied=0;
		for (const auto& frame : frames) {
			memcpy((char *)queueOUT.pkt.ptr+copied,frame.first,frame.second);
			copied+=frame.second;
			free(frame.first);
		}
		l_free(p2.size,p2.ptr);
	}
}


#ifdef PROXYSQL31
// Keep the allocation and copy out of the hot single-slab staging path.
__attribute__((noinline, cold)) static void coalesce_output_packets(MySQL_Data_Stream* stream) {
	constexpr unsigned int limit = 8 * 1024;
	queue_t& q = stream->queueOUT;
	PtrSizeArray* packets = stream->PSarrayOUT;
	// Only coalesce already-ready frontend replies at the start of staging.
	// Preserve borrowed spans, compression, authentication, packet history and mirror handling.
	if (stream->myds_type != MYDS_FRONTEND || q.buffer != q.storage || queue_data(q) != 0 || q.partial ||
			stream->DSS == STATE_CLIENT_AUTH_OK || !stream->myconn ||
			stream->myconn->get_status(STATUS_MYSQL_CONNECTION_COMPRESSION) ||
			(stream->sess && stream->sess->mirror) || packets->index(0)->size >= limit ||
			GloVars.global.data_packets_history_size) {
		return;
	}
	unsigned int combined_size = 0;
	unsigned int count = 0;
	while (count < packets->len) {
		const unsigned int size = packets->index(count)->size;
		if (size > limit - combined_size) break;
		combined_size += size;
		++count;
	}
	if (count < 2 || combined_size <= q.capacity) return;
	unsigned char* combined = static_cast<unsigned char*>(l_alloc(combined_size));
	if (!combined) return;
	unsigned int offset = 0;
	for (unsigned int i = 0; i < count; ++i) {
		PtrSize_t* packet = packets->index(i);
		memcpy(combined + offset, packet->ptr, packet->size);
		offset += packet->size;
		l_free(packet->size, packet->ptr);
	}
	packets->index(0)->ptr = combined;
	packets->index(0)->size = combined_size;
	packets->remove_index_range(1, count - 1);
	// The ordinary borrow counts the merged entry once.
	stream->pkts_sent += count - 1;
}
#endif

/*
 * Move packets from PSarrayOUT into the output send span.
 *
 * Two modes:
 *
 *   Staging (buffer == storage)
 *       Copy packet bytes into the owned ring until it is full or PSarrayOUT is
 *       empty. This is used for all ordinary protocol chatter and for every
 *       frame on a compressed connection. A packet larger than the ring is
 *       copied across several calls, with queueOUT.partial tracking progress.
 *
 *   Borrowing (buffer != storage)
 *       If the ring is empty and the next packet is larger than the ring, point
 *       buffer/size at the packet and publish it as a single span. No copy is
 *       made; the packet now belongs to the queue and is freed by
 *       release_borrowed_out_span() after send()/SSL_write() accepts it. This is
 *       the normal case for a 32 KiB result slab on an uncompressed connection.
 *
 * Invariants:
 *   - Borrowing only happens when queue_data(queueOUT) == 0, so the ring and the
 *     packet are never interleaved in one span.
 *   - A packet that does not fit is left in PSarrayOUT until the ring has
 *     drained; the guard below exits before assigning it.
 *   - While a span is borrowed this function does nothing (early return). The
 *     caller's writeout() loop drains the existing span first.
 *   - On the compressed path generate_compressed_packet() consumes packets from
 *     the front of PSarrayOUT itself, which is why the "leave it queued" guard
 *     is skipped there.
 *
 * Return value is the number of bytes made available this call (the span length
 * when borrowing). array2buffer_full() loops until it returns 0. Callers do not
 * otherwise interpret the value.
 */
int MySQL_Data_Stream::array2buffer() {
	int ret=0;
	unsigned int idx=0;
	bool cont=true;
	if (sess) {
		if (sess->mirror==true) { // if this is a mirror session, just empty it
			idx=PSarrayOUT->len;
			goto __exit_array2buffer;
		}
	}
#ifdef PROXYSQL31
	// A borrowed span is already the send buffer. Do not copy into it: buffer
	// points at the packet, not at the owned ring.
	if (queueOUT.buffer != queueOUT.storage) {
		return 0;
	}
#endif
	while (cont) {
		//VALGRIND_DISABLE_ERROR_REPORTING;
		if (queue_available(queueOUT)==0) {
			goto __exit_array2buffer;
		}
		if (queueOUT.partial==0) { // read a new packet
			if (PSarrayOUT->len-idx) {
				proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . DataStream: %p -- Removing a packet from array\n", sess, this);
#ifdef PROXYSQL31
				// A packet that does not fit in storage is sent in place, but only
				// once the ring is empty. Leave it queued until then.
				if (myconn->get_status(STATUS_MYSQL_CONNECTION_COMPRESSION)==false) {
					PtrSize_t* next = PSarrayOUT->index(idx);
					if (next->size > queueOUT.capacity && queue_data(queueOUT) != 0) {
						goto __exit_array2buffer;
					}
				}
#endif
				if (queueOUT.pkt.ptr) {
					//l_free(queueOUT.pkt.size,queueOUT.pkt.ptr);
					add_to_data_packet_history_without_alloc(data_packets_history_OUT,queueOUT.pkt.ptr,queueOUT.pkt.size);
					queueOUT.pkt.ptr=NULL;
				}
		//VALGRIND_ENABLE_ERROR_REPORTING;
				if (myconn->get_status(STATUS_MYSQL_CONNECTION_COMPRESSION)==true) {
					proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . DataStream: %p -- Compression enabled\n", sess, this);
#ifdef PROXYSQL31
					// Every compressed frame is staged through the ring, so a
					// compressed connection keeps the historical 32 KiB ring.
					// Uncompressed connections stay at QUEUE_OUT_DEFAULT_SIZE.
					if (queueOUT.capacity < QUEUE_OUT_COMPRESSED_SIZE) {
						// Retry every frame (a transient allocation failure can
						// clear), but log the failure only once per stream so a
						// persistent failure cannot flood the error log. The frame
						// still fits, it is just staged through the small ring.
						if (mysql_queue_grow(queueOUT, QUEUE_OUT_COMPRESSED_SIZE) == false) {
							if (queue_out_grow_failed == false) {
								queue_out_grow_failed = true;
								proxy_error("Session=%p . DataStream: %p -- Failed to grow the compressed output ring to %u bytes, staging in %u bytes\n", sess, this, QUEUE_OUT_COMPRESSED_SIZE, queueOUT.capacity);
							}
						}
					}
#endif
					generate_compressed_packet();	// it is copied directly into queueOUT.pkt					
				} else {
		//VALGRIND_DISABLE_ERROR_REPORTING;
					memcpy(&queueOUT.pkt,PSarrayOUT->index(idx), sizeof(PtrSize_t));
					idx++;
		//VALGRIND_ENABLE_ERROR_REPORTING;
					// This is a special case, needed because compression is enabled *after* the first OK. In
					// case of 'caching_sha2_password', not only the first packet needs to be processed, since
					// there are other scenarios in which one extra byte is sent prior to the final OK packet
					// flagging auth success. The generation of these extra packets should all be queued at
					// the same time, since they represent the final client response. Right now this is
					// handled during 'MySQL_Session::handler___status_CONNECTING_CLIENT___STATE_SERVER_HANDSHAKE'.
					// Because of this, we can make the assumption that once we have sent all the packets
					// currently in 'PSarrayOUT', it's safe to change the 'DSS' status, and enable compression
					// if connections requires it.
					if (DSS==STATE_CLIENT_AUTH_OK && idx == PSarrayOUT->len) {
						DSS=STATE_SLEEP;
						// enable compression
						if (myconn->options.server_capabilities & (CLIENT_COMPRESS | CLIENT_ZSTD_COMPRESSION_ALGORITHM)) {
							if (myconn->options.compression_min_length) {
								myconn->set_status(true, STATUS_MYSQL_CONNECTION_COMPRESSION);
							}
						} else {
							//explicitly disable compression
							myconn->options.compression_min_length=0;
							myconn->options.compression_zstd=false;
							myconn->options.zstd_compression_level=0;
							myconn->set_status(false, STATUS_MYSQL_CONNECTION_COMPRESSION);
						}
					}
				}
#ifdef DEBUG
				{ __dump_pkt(__func__,(unsigned char *)queueOUT.pkt.ptr,queueOUT.pkt.size); }
#endif
#ifdef PROXYSQL31
				// Ring is empty and this buffer does not fit in it. Point the span
				// at the packet (the compressed buffer, when compression built one).
				if (queue_data(queueOUT) == 0 && queueOUT.pkt.ptr &&
						queueOUT.pkt.size > queueOUT.capacity) {
					queueOUT.buffer = queueOUT.pkt.ptr;
					queueOUT.size = queueOUT.pkt.size;
					queueOUT.head = queueOUT.pkt.size;
					queueOUT.tail = 0;
					queueOUT.partial = 0;
					pkts_sent += 1;
					ret = static_cast<int>(queueOUT.pkt.size);
					goto __exit_array2buffer;
				}
#endif
			} else {
				cont=false;
				continue;
			}
		}
		int b= ( queue_available(queueOUT) > (queueOUT.pkt.size - queueOUT.partial) ? (queueOUT.pkt.size - queueOUT.partial) : queue_available(queueOUT) );
		//VALGRIND_DISABLE_ERROR_REPORTING;
		memcpy(queue_w_ptr(queueOUT), (unsigned char *)queueOUT.pkt.ptr + queueOUT.partial, b);
		//VALGRIND_ENABLE_ERROR_REPORTING;
		queue_w(queueOUT,b);
		proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . DataStream: %p -- Copied %d bytes into send buffer\n", sess, this, b);
		queueOUT.partial+=b;
		ret=b;
		if (queueOUT.partial==queueOUT.pkt.size) {
			if (queueOUT.pkt.ptr) {
				//l_free(queueOUT.pkt.size,queueOUT.pkt.ptr);
				add_to_data_packet_history_without_alloc(data_packets_history_OUT,queueOUT.pkt.ptr,queueOUT.pkt.size);
				queueOUT.pkt.ptr=NULL;
			}
			proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . DataStream: %p -- Packet completely written into send buffer\n", sess, this);
			queueOUT.partial=0;
			pkts_sent+=1;
		}
	}
__exit_array2buffer:
	if (idx) {
		PSarrayOUT->remove_index_range(0,idx);
	}
	return ret;
}

unsigned char * MySQL_Data_Stream::resultset2buffer(bool del) {
	unsigned int i;
	unsigned int l=0;
	unsigned char *mybuff=(unsigned char *)l_alloc(resultset_length);
	PtrSize_t *ps;
	for (i=0;i<resultset->len;i++) {
		ps=resultset->index(i);
		// Callers size the buffer, see #6229. Compare against the remaining space,
		// so the check cannot be defeated by unsigned wraparound.
		assert(ps->size <= resultset_length - l);
		if (ps->size > resultset_length - l) {
			proxy_error("Resultset packets exceed the buffer size of %u bytes: not copying\n", resultset_length);
			l_free(resultset_length, mybuff);
			return NULL;
		}
		memcpy(mybuff+l,ps->ptr,ps->size);
		if (del) l_free(ps->size,ps->ptr);
		l+=ps->size;
	}
	return mybuff;
};

void MySQL_Data_Stream::buffer2resultset(unsigned char *ptr, unsigned int size) {
	unsigned char *__ptr=ptr;
	mysql_hdr hdr;
	unsigned int l;
	void *buff = NULL;
	unsigned int bl;
	unsigned int bf;
	while (__ptr<ptr+size) {
		memcpy(&hdr,__ptr,sizeof(mysql_hdr));
		l=hdr.pkt_length+sizeof(mysql_hdr); // amount of space we need
		if (buff) {
			if ( bf < l ) {
				// we ran out of space
				resultset->add(buff,bl-bf);
				buff=NULL;
			}
		}
		if (buff == NULL) {
			if (__ptr+RESULTSET_BUFLEN_DS_1M <= ptr+size) {
				bl = RESULTSET_BUFLEN_DS_1M;
			} else {
				bl = RESULTSET_BUFLEN_DS_16K;
			}
			if (l > bl) {
				bl = l; // make sure there is the space to copy a packet
			}
			buff = malloc(bl);
			bf = bl;
		}
		memcpy((char *)buff + (bl-bf), __ptr, l);
		bf -= l;
		__ptr+=l;
/*
		l=hdr.pkt_length+sizeof(mysql_hdr);
		pkt=l_alloc(l);
		memcpy(pkt,__ptr,l);
		resultset->add(pkt,l);
		__ptr+=l;
*/
	}
	if (buff) {
		// last buffer to add
		resultset->add(buff,bl-bf);
	}
};

int MySQL_Data_Stream::array2buffer_full() {
#ifdef PROXYSQL31
	// Ordinary result construction already produces a single slab. Inspect
	// multiple queued entries once, before the staging/draining loop.
	if (unlikely(PSarrayOUT && PSarrayOUT->len > 1)) coalesce_output_packets(this);
#endif
	int rc=0;
	int r=0;
	while((r=array2buffer())) rc+=r;
	return rc; 
}

int MySQL_Data_Stream::assign_fd_from_mysql_conn() {
	assert(myconn);
	//proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, myds=%p, oldFD=%d, newFD=%d\n", this->sess, this, fd, myconn->myconn.net.fd);
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, myds=%p, oldFD=%d, newFD=%d\n", this->sess, this, fd, myconn->fd);
	fd=myconn->fd;
	return fd;
}

void MySQL_Data_Stream::sync_connecting_fd() {
	if (myconn == NULL || mypolls == NULL || fd == myconn->fd) return;
	assign_fd_from_mysql_conn();
	mypolls->update_fd_at_index(poll_fds_idx, fd);
}

#ifdef PROXYSQL31
void MySQL_Data_Stream::account_backend_attachment() {
	if (backend_attachment_accounted || !sess || !sess->thread || !sess->thread->track_backend_ownership ||
		!myconn || !myconn->parent || !myconn->parent->myhgc) return;
	sess->thread->account_backend_attach(myconn->parent);
	backend_attachment_accounted = true;
}

void MySQL_Data_Stream::account_backend_detachment() {
	if (!backend_attachment_accounted) return;
	assert(sess && sess->thread && myconn && myconn->parent);
	sess->thread->account_backend_detach(myconn->parent);
	if (!sess->thread->waiter_lists.empty())
		sess->thread->waiter_lists.backend_detached(myconn->parent->myhgc->hid);
	backend_attachment_accounted = false;
}
#endif

void MySQL_Data_Stream::unplug_backend() {
	DSS=STATE_NOT_INITIALIZED;
	myconn=NULL;
	myds_type=MYDS_BACKEND_NOT_CONNECTED;
	// Idle-backend pings can complete or fail before poll registration,
	// leaving mypolls == NULL with no poll entry to remove. Calling a member
	// through NULL is undefined even when poll_fds_idx == -1; this caused
	// crashes in v3.0.12. See https://github.com/sysown/proxysql/pull/6626.
	if (mypolls) mypolls->remove_index_fast(poll_fds_idx);
	mypolls=NULL;
	fd=0;
}

void MySQL_Data_Stream::set_net_failure() {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, myds=%p , myds_type:%d\n", this->sess, this, myds_type);
#ifdef DEBUG
	if (myds_type!=MYDS_FRONTEND) {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, myds=%p , myds_type:%d not frontend\n", this->sess, this, myds_type);
	}
#endif /* DEBUG */
	net_failure=true;
}

void MySQL_Data_Stream::setDSS_STATE_QUERY_SENT_NET() {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, myds=%p\n", this->sess, this);
	DSS=STATE_QUERY_SENT_NET;
}

void MySQL_Data_Stream::return_MySQL_Connection_To_Pool() {
	MySQL_Connection *mc=myconn;
	mc->last_time_used=sess->thread->curtime;

	// before detaching, check if last_HG_affected_rows matches . if yes, set it back to -1
	if (mybe) {
		if (mybe->hostgroup_id == sess->last_HG_affected_rows) {
			sess->last_HG_affected_rows = -1;
		}
	}

	if (!mc->reusable) {
		destroy_MySQL_Connection_From_Pool(true);
		return;
	}

	const bool too_many_stmts = mc->local_stmts->get_num_backend_stmts() > (unsigned int)GloMTH->variables.max_stmts_per_connection;
	const bool expired = mc->is_expired(mc->last_time_used);
	// NOTE: If the current session if in 'PINGING_SERVER' status, there is
	// no need to reset the session. The destruction and creation of a new
	// session in case this session has too many prepared statements will be
	// deferred to the next time the session is used outside 'PINGING_SERVER'
	// operation. For more context see #3502. A connection that already
	// exceeded 'connection_max_age_ms' is destroyed regardless of the session
	// status, otherwise the exemption would keep an aged connection in the
	// pool for as long as the session keeps pinging.
	if (expired) {
		destroy_MySQL_Connection_From_Pool(true);
	} else if (
		sess->status != PINGING_SERVER && too_many_stmts
	) {
		if (mysql_thread___reset_connection_algorithm == 2 && mc->healthy) {
			sess->create_new_session_and_reset_connection(this);
		} else {
			destroy_MySQL_Connection_From_Pool(true);
		}
	} else {
		detach_connection();
		unplug_backend();
#ifdef STRESSTEST_POOL
		MyHGM->push_MyConn_to_pool(mc);  // #644
#else
		sess->thread->push_MyConn_local(mc
#ifdef PROXYSQL31
            , sess
#endif
        );
#endif
	}
}

void MySQL_Data_Stream::free_mysql_real_query() {
	if (mysql_real_query.QueryPtr) {
		mysql_real_query.end();
	}
}

void MySQL_Data_Stream::destroy_queues() {
	queue_destroy(queueIN);
	queue_destroy(queueOUT);
}

void MySQL_Data_Stream::destroy_MySQL_Connection_From_Pool(bool sq) {
	MySQL_Connection *mc=myconn;
	mc->last_time_used=sess->thread->curtime;
	detach_connection();
	unplug_backend();
	mc->send_quit=sq;
	MyHGM->destroy_MyConn_from_pool(mc);
}

bool MySQL_Data_Stream::data_in_rbio() {
	if (BIO_number_written(rbio_ssl) > BIO_number_read(rbio_ssl)) {
		return true;
	}
	return false;
}

void MySQL_Data_Stream::reset_connection() {
	if (myconn) {
		if (mysql_thread___multiplexing && (DSS == STATE_MARIADB_GENERIC || DSS == STATE_READY) && myconn->healthy == true && myconn->reusable == true && myconn->IsActiveTransaction() == false && myconn->MultiplexDisabled() == false && myconn->async_state_machine == ASYNC_IDLE) {
			myconn->last_time_used = sess->thread->curtime;
			return_MySQL_Connection_To_Pool();
		}
		else {
			if (sess && sess->session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
				destroy_MySQL_Connection_From_Pool(true);
			}
			else {
				destroy_MySQL_Connection_From_Pool(false);
			}
		}
	}
}

void MySQL_Data_Stream::get_client_myds_info_json(json& j) {
	json& jc1 = j["client"];
	json& jc2 = j["conn"];
	jc1["stream"]["pkts_recv"] = pkts_recv;
	jc1["stream"]["pkts_sent"] = pkts_sent;
	jc1["stream"]["bytes_recv"] = bytes_info.bytes_recv;
	jc1["stream"]["bytes_sent"] = bytes_info.bytes_sent;
	jc1["client_addr"]["address"] = ( addr.addr ? addr.addr : "" );
	jc1["client_addr"]["port"] = addr.port;
	jc1["proxy_addr"]["address"] = ( proxy_addr.addr ? proxy_addr.addr : "" );
	jc1["proxy_addr"]["port"] = proxy_addr.port;
	if (PROXY_info != NULL) {
		jc1["PROXY_V1"]["source_address"] = PROXY_info->source_address;
		jc1["PROXY_V1"]["destination_address"] = PROXY_info->destination_address;
		jc1["PROXY_V1"]["proxy_address"] = PROXY_info->proxy_address;
		jc1["PROXY_V1"]["source_port"] = PROXY_info->source_port;
		jc1["PROXY_V1"]["destination_port"] = PROXY_info->destination_port;
		jc1["PROXY_V1"]["proxy_port"] = PROXY_info->proxy_port;
		// GHSA-gw94-85m2-x8v2: expose the UNKNOWN-frame signal so audit
		// consumers can distinguish a spec-compliant UNKNOWN observation
		// (source_address/destination_address intentionally empty) from
		// any other state where the address fields happen to be empty.
		jc1["PROXY_V1"]["header_was_unknown"] = PROXY_info->header_was_unknown;
	}
	jc1["encrypted"] = encrypted;
	if (encrypted) {
		const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
		if (cipher) {
			const char * name = SSL_CIPHER_get_name(cipher);
			if (name) {
				j["ssl_cipher"] = name;
			}
		}
	}
	jc1["DSS"] = DSS;
	jc1["switching_auth_sent"] = switching_auth_sent;
	jc1["switching_auth_type"] = switching_auth_type;
	jc1["prot"]["sent_auth_plugin_id"] = myprot.sent_auth_plugin_id;
	jc1["prot"]["auth_plugin_id"] = myprot.auth_plugin_id;
	if (!client_connect_attrs.empty()) {
		json& connect_attrs = jc1["connect_attrs"];
		for (const auto& [key, value] : client_connect_attrs) {
			connect_attrs[key] = value;
		}
	}

	switch (myprot.auth_plugin_id) {
		case AUTH_MYSQL_NATIVE_PASSWORD:
			jc1["prot"]["auth_plugin"] = "mysql_native_password";
			break;
		case AUTH_MYSQL_CLEAR_PASSWORD:
			jc1["prot"]["auth_plugin"] = "mysql_clear_password";
			break;
		case AUTH_MYSQL_CACHING_SHA2_PASSWORD:
			jc1["prot"]["auth_plugin"] = "caching_sha2_password";
			break;
#ifdef PROXYSQLED25519
		case AUTH_MYSQL_ED25519:
			jc1["prot"]["auth_plugin"] = "client_ed25519";
			break;
#endif
		default:
			break;
	}
	if (myconn != NULL) { // only if myconn is defined
		if (myconn->userinfo != NULL) { // only if userinfo is defined
			jc1["userinfo"]["username"]   = ( myconn->userinfo->username   ? myconn->userinfo->username   : "" );
			jc1["userinfo"]["schemaname"] = ( myconn->userinfo->schemaname ? myconn->userinfo->schemaname : "" );
#ifdef DEBUG
			jc1["userinfo"]["password"]   = ( myconn->userinfo->password   ? "(redacted)" : "" );
#endif
		}
		jc2["session_track_gtids"] = ( myconn->options.session_track_gtids ? myconn->options.session_track_gtids : "") ;
		json& user_variables_json = jc2["user_variables"];
		user_variables_json["count"] = myconn->user_variables.size();
		user_variables_json["stored_bytes"] = myconn->user_variables.stored_bytes();
		const std::string user_variables_fingerprint = myconn->user_variables.diagnostic_fingerprint();
		if (!user_variables_fingerprint.empty()) {
			user_variables_json["fingerprint"] = user_variables_fingerprint;
		}
		for (auto idx = 0; idx < SQL_NAME_LAST_LOW_WM; idx++) {
			myconn->variables[idx].fill_client_internal_session(jc2, idx);
		}
		{
			for (std::vector<uint32_t>::const_iterator it_c = myconn->dynamic_variables_idx.begin(); it_c != myconn->dynamic_variables_idx.end(); it_c++) {
				myconn->variables[*it_c].fill_client_internal_session(jc2, *it_c);
			}
		}

		jc2["autocommit"] = ( myconn->options.autocommit ? "ON" : "OFF" );
		jc2["client_flag"]["value"] = myconn->options.client_flag;
		jc2["client_flag"]["client_found_rows"] = (myconn->options.client_flag & CLIENT_FOUND_ROWS ? 1 : 0);
		jc2["client_flag"]["client_multi_statements"] = (myconn->options.client_flag & CLIENT_MULTI_STATEMENTS ? 1 : 0);
		jc2["client_flag"]["client_multi_results"] = (myconn->options.client_flag & CLIENT_MULTI_RESULTS ? 1 : 0);
		jc2["client_flag"]["client_deprecate_eof"] = (myconn->options.client_flag & CLIENT_DEPRECATE_EOF ? 1 : 0);
#ifdef PROXYSQL31
		jc2["client_flag"]["client_query_attributes"] = (myconn->options.client_flag & CLIENT_QUERY_ATTRIBUTES ? 1 : 0);
#endif
		jc2["no_backslash_escapes"] = myconn->options.no_backslash_escapes;
		jc2["status"]["compression"] = myconn->get_status(STATUS_MYSQL_CONNECTION_COMPRESSION);
		std::map<uint32_t, uint64_t> client_stmt_to_global_ids;
		for (const auto& c : myconn->local_stmts->client_stmt_to_global_ids) {
			client_stmt_to_global_ids.emplace(c.first, c.second.global_id);
		}
		jc2["ps"]["client_stmt_to_global_ids"] = client_stmt_to_global_ids;
	}
}
