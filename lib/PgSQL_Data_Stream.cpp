
#include "proxysql.h"
#include "cpp.h"
#include <zlib.h>
#include <algorithm>
#ifndef UNIX_PATH_MAX
#define UNIX_PATH_MAX    108
#endif 

#include "PgSQL_PreparedStatement.h"
#include "PgSQL_Data_Stream.h"

#include <sys/socket.h>
#include <sys/uio.h>

#include "openssl/x509v3.h"
#include "openssl/crypto.h"   // OPENSSL_cleanse - a wipe the compiler is not allowed to drop

#define RESULTSET_BUFLEN_DS_16K 16000
#define RESULTSET_BUFLEN_DS_1M 1000*1024

extern PgSQL_Threads_Handler* GloPTH;

#ifdef DEBUG
static void __dump_pkt(const char* func, unsigned char* _ptr, unsigned int len) {

	if (GloVars.global.gdbg == 0) return;
	if (GloVars.global.gdbg_lvl[PROXY_DEBUG_PKT_ARRAY].verbosity < 8) return;
	unsigned int i;
	fprintf(stderr, "DUMP %d bytes FROM %s\n", len, func);
	for (i = 0; i < len; i++) {
		if (isprint(_ptr[i])) fprintf(stderr, "%c", _ptr[i]); else fprintf(stderr, ".");
		if (i > 0 && (i % 16 == 15 || i == len - 1)) {
			unsigned int j;
			if (i % 16 != 15) {
				j = 15 - i % 16;
				while (j--) fprintf(stderr, " ");
			}
			fprintf(stderr, " --- ");
			for (j = (i == len - 1 ? ((int)(i / 16)) * 16 : i - 15); j <= i; j++) {
				fprintf(stderr, "%02x ", _ptr[j]);
			}
			fprintf(stderr, "\n");
		}
	}
	fprintf(stderr, "\n\n");


}
#endif

#ifdef PROXYSQL31
// Allocate the owned ring. `capacity` is fixed for the life of the queue;
// PostgreSQL has no per-connection output compression, so queueOUT never grows.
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
// (a PSarrayOUT packet), which is not ours to free a second time. pkt.ptr is
// the queue's responsibility whether it is a staged packet or a borrowed span.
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

// Compact queued bytes to offset 0. Valid only for queueIN: queueOUT can hold a
// borrowed span (buffer != storage) or a partially staged packet, and moving its
// bytes would invalidate the pointer handed to send().
#define queue_zero(_q) { \
  if (_q.tail != 0) { \
	memmove(_q.buffer, (unsigned char *)_q.buffer + _q.tail, _q.head - _q.tail); \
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

static enum pgsql_sslstatus get_sslstatus(SSL* ssl, int n)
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
		return PGSQL_SSLSTATUS_OK;
	case SSL_ERROR_WANT_WRITE:
	case SSL_ERROR_WANT_READ:
		return PGSQL_SSLSTATUS_WANT_IO;
	case SSL_ERROR_ZERO_RETURN:
	case SSL_ERROR_SYSCALL:
	default:
		// drain the queue; any consumer that wanted the details should have read them
		// before returning to this point
		while (ERR_get_error()) { /* discard */ }
		return PGSQL_SSLSTATUS_FAIL;
	}
}


void PgSQL_Data_Stream::queue_encrypted_bytes(const char* buf, size_t len) {
	ssl_write_buf = (char*)realloc(ssl_write_buf, ssl_write_len + len);
	memcpy(ssl_write_buf + ssl_write_len, buf, len);
	ssl_write_len += len;
	//proxy_info("New ssl_write_len size: %u\n", ssl_write_len);
}

#ifdef PROXYSQL31
// Best effort: the stream is about to be shut down, so push any pending alert
// to the client now instead of leaving it in the queue.
void PgSQL_Data_Stream::flush_tls_output_on_failure() {
	char buf[MY_SSL_BUFFER];
	if (ssl_write_len > 0) {
		ssize_t w = send(fd, ssl_write_buf, ssl_write_len, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (w < 0 || (size_t)w < ssl_write_len) return; // ssl_write_len stays stale: TLS output state is dead, callers always shut_soft()
		ssl_write_len = 0;
	}
	int n;
	while ((n = BIO_read(wbio_ssl, buf, sizeof(buf))) > 0) {
		if (send(fd, buf, n, MSG_NOSIGNAL | MSG_DONTWAIT) != n) return;
	}
}
#endif // PROXYSQL31

enum pgsql_sslstatus PgSQL_Data_Stream::do_ssl_handshake() {
	char buf[MY_SSL_BUFFER];
	enum pgsql_sslstatus status;
	int n = SSL_do_handshake(ssl);
	if (n == 1) {
		//proxy_info("SSL handshake completed\n");
		X509* cert;
		cert = SSL_get_peer_certificate(ssl);
		if (cert) {
			GENERAL_NAMES* alt_names = (stack_st_GENERAL_NAME*)X509_get_ext_d2i((X509*)cert, NID_subject_alt_name, 0, 0);
			int alt_name_count = sk_GENERAL_NAME_num(alt_names);

			// Iterate all the SAN names, looking for SPIFFE identifier
			for (int i = 0; i < alt_name_count; i++) {
				GENERAL_NAME* san = sk_GENERAL_NAME_value(alt_names, i);

				// We only care about URI names
				if (san->type == GEN_URI) {
					if (san->d.uniformResourceIdentifier->data) {
						const char* resource_data =
							reinterpret_cast<const char*>(san->d.uniformResourceIdentifier->data);
						const char* spiffe_loc = strstr(resource_data, "spiffe");

						// First name starting with 'spiffe' is considered the match.
						if (spiffe_loc == resource_data) {
							x509_subject_alt_name = strdup(resource_data);
						}
					}
				}
			}

			sk_GENERAL_NAME_pop_free(alt_names, GENERAL_NAME_free);
			X509_free(cert);
		}
		else {
			// we currently disable this annoying error
			// in future we can configure this as per user level, specifying if the certificate is mandatory or not
			// see issue #3424
			//proxy_error("X509 error: no required certificate sent by client\n");
		}
		// In case the supplied certificate has a 'SAN'-'URI' identifier
		// starting with 'spiffe', client certificate verification is performed.
		if (x509_subject_alt_name != NULL) {
			long rc = SSL_get_verify_result(ssl);
			if (rc != X509_V_OK) {
				proxy_error("Disconnecting %s:%d: X509 client SSL certificate verify error: (%ld:%s)\n", addr.addr, addr.port, rc, X509_verify_cert_error_string(rc));
				return PGSQL_SSLSTATUS_FAIL;
			}
		}
#ifdef PROXYSQL31
		// As PostgreSQL: with no SSLRequest first, only ALPN says the client speaks its protocol.
		if (direct_tls) {
			const unsigned char* alpn = nullptr;
			unsigned int alpn_len = 0;
			SSL_get0_alpn_selected(ssl, &alpn, &alpn_len);
			if (alpn == nullptr) {
				proxy_error("received direct SSL connection request without ALPN protocol negotiation extension. Client %s:%d\n", addr.addr, addr.port);
				// With TLS 1.2 our Finished is still queued: send it, so the client sees the handshake complete.
				flush_tls_output_on_failure();
				return PGSQL_SSLSTATUS_FAIL;
			}
		}
		// Publish the fast path only after the certificate checks above.
		tls13_handshake_complete = myds_type == MYDS_FRONTEND &&
			SSL_version(ssl) == TLS1_3_VERSION;
#endif
	}
	status = get_sslstatus(ssl, n);
	//proxy_info("SSL status = %d\n", status);
	/* Did SSL request to write bytes? */
	if (status == PGSQL_SSLSTATUS_WANT_IO) {
		//proxy_info("SSL status is WANT_IO %d\n", status);
		do {
			n = BIO_read(wbio_ssl, buf, sizeof(buf));
			//proxy_info("BIO read = %d\n", n);
			if (n > 0) {
				//proxy_info("Queuing %d encrypted bytes\n", n);
				queue_encrypted_bytes(buf, n);
			}
			else if (!BIO_should_retry(wbio_ssl)) {
				//proxy_info("BIO_should_retry failed\n");
				return PGSQL_SSLSTATUS_FAIL;
			}
		} while (n > 0);
	}
#ifdef PROXYSQL31
	else if (status == PGSQL_SSLSTATUS_FAIL && myds_type == MYDS_FRONTEND) {
		flush_tls_output_on_failure();
	}
#endif
	return status;
}

void* PgSQL_Data_Stream::operator new(size_t size) {
	return l_alloc(size);
}

void PgSQL_Data_Stream::operator delete(void* ptr) {
	l_free(sizeof(PgSQL_Data_Stream), ptr);
}

// Constructor
PgSQL_Data_Stream::PgSQL_Data_Stream() {
	bytes_info.bytes_recv = 0;
	bytes_info.bytes_sent = 0;
	pkts_recv = 0;
	pkts_sent = 0;
	write_head_partial = 0;
	client_addr = NULL;

	addr.addr = NULL;
	addr.port = 0;
	proxy_addr.addr = NULL;
	proxy_addr.port = 0;

	sess = NULL;
	pgsql_real_query.pkt.ptr = NULL;
	pgsql_real_query.pkt.size = 0;
	pgsql_real_query.QueryPtr = NULL;
	pgsql_real_query.QuerySize = 0;

	query_retries_on_failure = 0;
	connect_retries_on_failure = 0;
	max_connect_time = 0;
	wait_until = 0;
	pause_until = 0;
	kill_type = 0;
	cancel_query = false;
	connect_tries = 0;
	poll_fds_idx = -1;
	//resultset_length = 0;
	fd = -1;

	revents = 0;

	PSarrayIN = NULL;
	PSarrayOUT = NULL;
	//resultset = NULL;
#ifdef PROXYSQL31
	queue_init(queueIN, QUEUE_IN_DEFAULT_SIZE);
	queue_init(queueOUT, QUEUE_OUT_DEFAULT_SIZE);
#else
	queue_init(queueIN, QUEUE_T_DEFAULT_SIZE);
	queue_init(queueOUT, QUEUE_T_DEFAULT_SIZE);
#endif
	mybe = NULL;
	active = 1;
	mypolls = NULL;
	myconn = NULL;	// 20141011
	DSS = STATE_NOT_CONNECTED;
	encrypted = false;
	switching_auth_stage = 0;
	switching_auth_type = 0;
	tmp_charset = 0;
	x509_subject_alt_name = NULL;
	ssl = NULL;
	rbio_ssl = NULL;
	wbio_ssl = NULL;
	backend_tls_adopted = false;
	ssl_write_len = 0;
	ssl_write_buf = NULL;
	net_failure = false;
	CompPktIN.pkt.ptr = NULL;
	CompPktIN.pkt.size = 0;
	CompPktIN.partial = 0;
	CompPktOUT.pkt.ptr = NULL;
	CompPktOUT.pkt.size = 0;
	CompPktOUT.partial = 0;
	//multi_pkt.ptr = NULL;
	//multi_pkt.size = 0;

	statuses.questions = 0;
	statuses.pgconnpoll_get = 0;
	statuses.pgconnpoll_put = 0;

	com_field_wild = NULL;
	scram_state = nullptr;
}

// Destructor
PgSQL_Data_Stream::~PgSQL_Data_Stream() {

	queue_destroy(queueIN);
	queue_destroy(queueOUT);
	if (client_addr) {
		free(client_addr);
		client_addr = NULL;
	}
	if (addr.addr) {
		free(addr.addr);
		addr.addr = NULL;
	}
	if (proxy_addr.addr) {
		free(proxy_addr.addr);
		proxy_addr.addr = NULL;
	}
#ifdef PROXYSQL31
	delete PROXY_info;
	PROXY_info = nullptr;
#endif // PROXYSQL31

	free_pgsql_real_query();

	if (com_field_wild) {
		free(com_field_wild);
		com_field_wild = NULL;
	}

	proxy_debug(PROXY_DEBUG_NET, 1, "Shutdown Data Stream. Session=%p, DataStream=%p\n", sess, this);
	PtrSize_t pkt;
	if (PSarrayIN) {
		while (PSarrayIN->len) {
			PSarrayIN->remove_index_fast(0, &pkt);
			l_free(pkt.size, pkt.ptr);
		}
		delete PSarrayIN;
	}
	if (PSarrayOUT) {
		while (PSarrayOUT->len) {
			PSarrayOUT->remove_index_fast(0, &pkt);
			l_free(pkt.size, pkt.ptr);
		}
		delete PSarrayOUT;
	}

	/**
	 * @brief Remove PostgreSQL data stream from poll set during destruction
	 *
	 * This usage pattern demonstrates how ProxySQL_Poll is used during PgSQL_Data_Stream cleanup:
	 * - Removes the data stream entry from the poll set to prevent polling on closed socket
	 * - Uses the stored poll_fds_idx for efficient removal (O(1) operation)
	 * - Called only if mypolls is not NULL (data stream is registered with a poll instance)
	 *
	 * Usage pattern: if (mypolls) mypolls->remove_index_fast(poll_fds_idx)
	 * - mypolls: Check if data stream is registered with a poll instance
	 * - remove_index_fast(poll_fds_idx): Remove by stored index from data stream
	 *
	 * Called during: PgSQL_Data_Stream destructor
	 * Purpose: Prevent memory leaks and ensure proper cleanup of poll entries
	 *
	 * Note: Each data stream maintains its poll_fds_idx to track its position in the poll array
	 *       for efficient removal without requiring find_index() lookup.
	 */
	if (mypolls) mypolls->remove_index_fast(poll_fds_idx);

	if (fd > 0) {
		//	// Changing logic here. The socket should be closed only if it is not a backend
		if (myds_type == MYDS_FRONTEND) {
			proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess:%p , MYDS:%p , PgSQL_Connection %p %s: shutdown socket\n", sess, this, myconn, (myconn ? "not reusable" : "is empty"));
			shut_hard();
		}
	}
	// Commenting the follow line of code and adding an assert. We should ensure that if a myconn exists it should be removed *before*
	if (myds_type == MYDS_BACKEND || myds_type == MYDS_BACKEND_NOT_CONNECTED) {
		assert(myconn == NULL);
	}
	if (myconn && (myds_type == MYDS_FRONTEND)) { delete myconn; myconn = NULL; }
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
	// Ciphertext that a closed session never got to send.
	if (ssl_write_buf) {
		free(ssl_write_buf);
		ssl_write_buf = NULL;
	}
	//if (multi_pkt.ptr) {
	//	l_free(multi_pkt.size, multi_pkt.ptr);
	//	multi_pkt.ptr = NULL;
	//	multi_pkt.size = 0;
	//}
	if (CompPktIN.pkt.ptr) {
		l_free(CompPktIN.pkt.size, CompPktIN.pkt.ptr);
		CompPktIN.pkt.ptr = NULL;
		CompPktIN.pkt.size = 0;
	}
	if (CompPktOUT.pkt.ptr) {
		l_free(CompPktOUT.pkt.size, CompPktOUT.pkt.ptr);
		CompPktOUT.pkt.ptr = NULL;
		CompPktOUT.pkt.size = 0;
	}
	if (x509_subject_alt_name) {
		free(x509_subject_alt_name);
		x509_subject_alt_name = NULL;
	}

	free_scram_state(scram_state);
	clear_pending_auth_secret();
}

void PgSQL_Data_Stream::clear_pending_auth_secret() {
	if (pending_auth_secret) {
		OPENSSL_cleanse(pending_auth_secret, strlen(pending_auth_secret));
		free(pending_auth_secret);
		pending_auth_secret = NULL;
	}
}

// this function initializes a PgSQL_Data_Stream 
void PgSQL_Data_Stream::init() {
	if (myds_type != MYDS_LISTENER) {
		proxy_debug(PROXY_DEBUG_NET, 1, "Init Data Stream. Session=%p, DataStream=%p -- type %d\n", sess, this, myds_type);
		if (PSarrayIN == NULL) PSarrayIN = new PtrSizeArray();
		if (PSarrayOUT == NULL) PSarrayOUT = new PtrSizeArray();
		//		if (PSarrayOUTpending==NULL) PSarrayOUTpending= new PtrSizeArray();
		//if (resultset == NULL) resultset = new PtrSizeArray();

		if (unlikely(GloVars.global.data_packets_history_size)) {
			data_packets_history_IN.set_max_size(GloVars.global.data_packets_history_size);
			data_packets_history_OUT.set_max_size(GloVars.global.data_packets_history_size);
		}
	}
	if (myds_type != MYDS_FRONTEND) {
		queue_destroy(queueIN);
		queue_destroy(queueOUT);
	}
}

#ifdef PROXYSQL31
void PgSQL_Data_Stream::reinit_queues() {
	if (queueIN.storage == NULL)
		queue_init(queueIN, QUEUE_IN_DEFAULT_SIZE);
	if (queueOUT.storage == NULL)
		queue_init(queueOUT, QUEUE_OUT_DEFAULT_SIZE);
}
#else
void PgSQL_Data_Stream::reinit_queues() {
	if (queueIN.buffer == NULL)
		queue_init(queueIN, QUEUE_T_DEFAULT_SIZE);
	if (queueOUT.buffer == NULL)
		queue_init(queueOUT, QUEUE_T_DEFAULT_SIZE);
}
#endif // PROXYSQL31

// this function initializes a PgSQL_Data_Stream with arguments
void PgSQL_Data_Stream::init(PgSQL_DS_type _type, PgSQL_Session* _sess, int _fd) {
	myds_type = _type;
	sess = _sess;
	init();
	fd = _fd;
	proxy_debug(PROXY_DEBUG_NET, 1, "Initialized Data Stream. Session=%p, DataStream=%p, type=%d, fd=%d, myconn=%p\n", sess, this, myds_type, fd, myconn);
	//if (myconn==NULL) myconn = new PgSQL_Connection();
	if (myconn) myconn->fd = fd;
}

// Soft shutdown of socket : it only deactivate the data stream
// TODO: should check the status of the data stream, and identify if it is safe to reconnect or if the session should be destroyed
void PgSQL_Data_Stream::shut_soft() {
	proxy_debug(PROXY_DEBUG_NET, 4, "Shutdown soft fd=%d. Session=%p, DataStream=%p\n", fd, sess, this);
	active = 0;
	set_net_failure();
	//if (sess) sess->net_failure=1;
}

// Hard shutdown of socket
void PgSQL_Data_Stream::shut_hard() {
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

void PgSQL_Data_Stream::check_data_flow() {
	// This does not apply to frontend data streams because response data is buffered during extended queries.
	// Nor to fast forward: during a COPY FROM the backend may send an error or a notice while client data
	// is still queued for it, and the session relays that message to the client.
	if ((myds_type != MYDS_FRONTEND) && !(sess && sess->session_fast_forward) &&
		(PSarrayIN->len || queue_data(queueIN)) && (PSarrayOUT->len || queue_data(queueOUT))) {
		// there is data at both sides of the data stream: this is considered a fatal error
		proxy_error("Session=%p, DataStream=%p -- Data at both ends of a PgSQL data stream: IN <%d bytes %d packets> , OUT <%d bytes %d packets>\n", sess, this, PSarrayIN->len, queue_data(queueIN), PSarrayOUT->len, queue_data(queueOUT));
		shut_soft();
		generate_coredump();
	}
	if ((myds_type == MYDS_BACKEND) && myconn && (myconn->fd == 0) && (revents & POLLOUT)) {
		int rc;
		int error;
		socklen_t len = sizeof(error);
		rc = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len);
		assert(rc == 0);
		if (error == 0) {
			myconn->fd = fd; // connect succeeded
		}
		else {
			errno = error;
			perror("check_data_flow");
			shut_soft();
		}
	}
}

int PgSQL_Data_Stream::read_from_net(bool allow_recv) {
	if (myds_type == MYDS_FRONTEND && (revents & POLLERR) && !(revents & POLLIN)) {
		// An error-only event has no POLLIN to drive recv(). Deactivate the
		// frontend now so paused sessions are reaped by the worker too.
		shut_soft();
		return -1;
	}
	if (encrypted) {
		//proxy_info("Entering\n");
	}
	if ((revents & POLLHUP) && ((revents & POLLIN) == 0)) {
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
	if ((revents & POLLIN) == 0) return 0;

	int r = 0;
	int s = queue_available(queueIN);
	if (encrypted) {
		//	proxy_info("Queue available of %d bytes\n", s);
	}
	if (encrypted == false) {
		if (pkts_recv) {
			r = recv(fd, queue_w_ptr(queueIN), s, 0);
		}
		else {
			if (queueIN.partial == 0) {
				// we are reading the very first packet
				// to avoid issue with SSL, we will only read the header and eventually the first packet
#ifdef PROXYSQL31
				// The rest of a PROXY header split by the network (see below).
				if (proxy_header_len > 0) {
					if (!read_proxy_protocol_header()) {
						shut_soft();
						return -1;
					}
					return 0; // the startup packet (or a direct TLS ClientHello) is read on the next POLLIN
				}
#endif // PROXYSQL31
				r = recv(fd, queue_w_ptr(queueIN), 5, 0);
#ifdef PROXYSQL31
				// PROXY protocol v1 (pgsql-proxy_protocol_networks): a load balancer may send a text
				// header before the startup packet. The bytes read here cannot start a valid first
				// packet ('P' as the first byte of a length is far above the queue capacity), so this
				// does not change how any PostgreSQL client is read. The header is consumed, never
				// committed to queueIN, and the startup packet is then read as the first packet, as
				// usual. A header split by the network, even within these 5 bytes, is completed on
				// the next reads.
				if (r > 0 && myds_type == MYDS_FRONTEND && !proxy_header_checked && !first_byte_checked
					&& memcmp(queue_w_ptr(queueIN), "PROXY", std::min(r, 5)) == 0) {
					memcpy(proxy_header_buf, queue_w_ptr(queueIN), r);
					proxy_header_len = r;
					bytes_info.bytes_recv += r;
					if (!read_proxy_protocol_header()) {
						shut_soft();
						return -1;
					}
					return 0; // the startup packet (or a direct TLS ClientHello) is read on the next POLLIN
				}
				// v3.1+ only: on the v3.0 tier these bytes still read as a packet and close the connection, as before.
				// Direct TLS (PostgreSQL 17+ sslnegotiation=direct): the client opens with a TLS handshake record
				// (0x16) instead of a startup packet. Spotted in this read, so no extra syscall: as PostgreSQL's
				// raw_buf, the bytes already read are replayed into OpenSSL. EOF and EAGAIN are left to the code below.
				// The Unix socket refusal matches PostgreSQL; an SSLRequest on a Unix socket still gets 'S' here,
				// where PostgreSQL answers 'N' (unchanged ProxySQL behaviour, outside direct TLS).
				if (r > 0 && myds_type == MYDS_FRONTEND && !first_byte_checked) {
					first_byte_checked = true;
					proxy_header_checked = true; // the PROXY header can only come first
					const unsigned char* first = (const unsigned char*)queue_w_ptr(queueIN);
					if (first[0] == 0x16) {
						const char* refusal = !pgsql_thread___have_ssl ? "pgsql-have_ssl is false" :
							(client_addr && client_addr->sa_family == AF_UNIX) ? "not supported on a Unix socket" : nullptr;
						if (refusal) {
							proxy_error("Direct TLS connection from %s:%d refused: %s\n", addr.addr, addr.port, refusal);
							shut_soft();
							return -1;
						}
						if (!start_client_tls()) {
							shut_soft();
							return -1;
						}
						direct_tls = true;
						// TLS bytes, not a packet: never committed to queueIN. The handshake is driven here, as
						// the TLS branch does, so it cannot complete inside SSL_read() past do_ssl_handshake()'s checks.
						if (BIO_write(rbio_ssl, first, r) <= 0 || do_ssl_handshake() == PGSQL_SSLSTATUS_FAIL) {
							shut_soft();
							return -1;
						}
						return 0; // the rest of the ClientHello is read by the TLS branch on the next POLLIN
					}
				}
#endif // PROXYSQL31
				if (r == 5) {
					// let's try to read a whole packet
					unsigned int read_pos = 0;
					unsigned char* buff = (unsigned char*)queueIN.buffer;
					const uint8_t type8 = buff[0];
					if (type8 != 0)
						read_pos++;

					uint32_t length = 0;
					unsigned a, b, c, d;
					a = buff[read_pos++];
					b = buff[read_pos++];
					c = buff[read_pos++];
					d = buff[read_pos++];
					length = (a << 24) | (b << 16) | (c << 8) | d;

					// GHSA-58ww-865x-grpr: bound the declared packet length by the
					// remaining capacity of queueIN. Without this check an unauthenticated
					// client can drive a heap out-of-bounds write into the fixed-size
					// 32KB input queue by sending an oversized first PostgreSQL packet.
					if (length > (uint32_t)(s - 5)) {
						proxy_error("Oversized first packet from PgSQL client: length=%u exceeds queue capacity (%d). Closing fd=%d\n",
							length, s - 5, fd);
						shut_soft();
						return -1;
					}

					r += recv(fd, queue_w_ptr(queueIN) + 5, length, 0);
				}
			}
			else {
				r = recv(fd, queue_w_ptr(queueIN), s, 0);
			}
		}
	}
	else { // encrypted == true
		/*
				if (!SSL_is_init_finished(ssl)) {
					int ret = SSL_do_handshake(ssl);
					int ret2;
					if (ret != 1) {
						//ERR_print_errors_fp(stderr);
						ret2 = SSL_get_error(ssl, ret);
						fprintf(stderr,"%d\n",ret2);
					}
					return 0;
				} else {
					r = SSL_read (ssl, queue_w_ptr(queueIN), s);
				}
		*/
		PROXY_TRACE();
		if (s < MY_SSL_BUFFER) {
			return 0;	// no enough space for reads
		}
		// Nothing left to decrypt is not an EOF: return before the EOF handling below.
		if (!allow_recv && !data_in_rbio()) {
			return 0;
		}
		// In fast forward one socket read takes as much as a plain read does (a whole queueIN), as the
		// socket is read once per poll pass. Other sessions read MY_SSL_BUFFER on every turn, as before.
		char buf[QUEUE_T_DEFAULT_SIZE];
		const size_t recv_len = (sess && sess->session_fast_forward) ? sizeof(buf) : MY_SSL_BUFFER;
		//ssize_t n = read(fd, buf, sizeof(buf));
		int n = allow_recv ? recv(fd, buf, recv_len, 0) : 0;
		//proxy_info("SSL recv of %d bytes\n", n);
		proxy_debug(PROXY_DEBUG_NET, 7, "Session=%p: recv() read %d bytes. num_write: %lu ,  num_read: %lu\n", sess, n, BIO_number_written(rbio_ssl), BIO_number_read(rbio_ssl));
		if (n > 0 || BIO_number_written(rbio_ssl) > BIO_number_read(rbio_ssl)) {
			//on_read_cb(buf, (size_t)n);
			enum pgsql_sslstatus status;
			char buf2[MY_SSL_BUFFER];
			int n2;
			//enum pgsql_sslstatus pgsql_status;
			char* src = buf;
			int len = n;
			while (len > 0) {
				n2 = BIO_write(rbio_ssl, src, len);
				proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p: write %d bytes into BIO %p, len=%d\n", sess, n2, rbio_ssl, len);
				//proxy_info("BIO_write with len = %d and %d bytes\n", len , n2);
				if (n2 <= 0) {
					shut_soft();
					return -1;
				}
				src += n2;
				len -= n2;
#ifdef PROXYSQL31
				if (!ssl_handshake_is_complete()) {
#else
				if (!SSL_is_init_finished(ssl)) {
#endif
					//proxy_info("SSL_is_init_finished NOT completed\n");
					if (do_ssl_handshake() == PGSQL_SSLSTATUS_FAIL) {
						//proxy_info("SSL_is_init_finished failed!!\n");
						shut_soft();
						return -1;
					}
#ifdef PROXYSQL31
					if (!ssl_handshake_is_complete()) {
#else
					if (!SSL_is_init_finished(ssl)) {
#endif
						//proxy_info("SSL_is_init_finished yet NOT completed\n");
						return 0;
					}
				}
				else {
					//proxy_info("SSL_is_init_finished completed\n");
				}
			}
			n2 = SSL_read(ssl, queue_w_ptr(queueIN), s);
			proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p: read %d bytes from BIO %p into a buffer with %d bytes free\n", sess, n2, rbio_ssl, s);
			r = n2;
			//proxy_info("Read %d bytes from SSL\n", r);
			if (n2 > 0) {
			}
			/*
						do {
							n2 = SSL_read(ssl, buf2, sizeof(buf2));
							if (n2 > 0) {

							}
						} while (n > 0);
			*/
			status = get_sslstatus(ssl, n2);
			//proxy_info("SSL status = %d\n", status);
			if (status == PGSQL_SSLSTATUS_WANT_IO) {
				do {
					n2 = BIO_read(wbio_ssl, buf2, sizeof(buf2));
					//proxy_info("BIO_read with %d bytes\n", n2);
					if (n2 > 0) {
						queue_encrypted_bytes(buf2, n2);
					}
					else if (!BIO_should_retry(wbio_ssl)) {
						shut_soft();
						return -1;
					}
				} while (n2 > 0);
			}
			if (status == PGSQL_SSLSTATUS_FAIL) {
				shut_soft();
				return -1;
			}
		}
		else {
			// Nothing to decrypt: n is recv()'s own result, so handle it as a plain read does.
			// SSL_get_error() below would test errno, which recv() returning 0 leaves stale.
			if (n == 0 || (n == -1 && errno != EINTR && errno != EAGAIN)) {
				shut_soft();
				return -1;
			}
			r = n;
			//r += SSL_read (ssl, queue_w_ptr(queueIN), s);
			//proxy_info("Read %d bytes from SSL\n", r);
		}
	}
	//__exit_read_from_next:
	proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p: read %d bytes from fd %d into a buffer of %d bytes free\n", sess, r, fd, s);
	//proxy_error("read %d bytes from fd %d into a buffer of %d bytes free\n", r, fd, s);
	if (r < 1) {
		if (encrypted == false) {
			int myds_errno = errno;
			if (r == 0 || (r == -1 && myds_errno != EINTR && myds_errno != EAGAIN)) {
				shut_soft();
			}
		}
		else {
			int ssl_ret = SSL_get_error(ssl, r);
			proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p, Datastream=%p -- session_id: %u , SSL_get_error(): %d , errno: %d\n", sess, this, sess->thread_session_id, ssl_ret, errno);
			if (ssl_ret == SSL_ERROR_SYSCALL && (errno == EINTR || errno == EAGAIN)) {
				// the read was interrupted, do nothing
				proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p, Datastream=%p -- SSL_get_error() is SSL_ERROR_SYSCALL, errno: %d\n", sess, this, errno);
			}
			else {
				if (r == 0) { // we couldn't read any data
					if (revents & POLLIN) {
						// If revents is holding either POLLIN, or POLLIN and POLLHUP, but 'recv()' returns 0,
						// reading no data, the socket has been already closed by the peer. Due to this we can
						// ignore POLLHUP in this check, since we should reach here ONLY if POLLIN was set.
						proxy_debug(PROXY_DEBUG_NET, 5, "Session=%p, Datastream=%p -- shutdown soft\n", sess, this);
						shut_soft();
					}
				}
				if (ssl_ret != SSL_ERROR_WANT_READ && ssl_ret != SSL_ERROR_WANT_WRITE) shut_soft();
				// it seems we end in shut_soft() anyway
			}
		}
	}
	else {
		queue_w(queueIN, r);
		bytes_info.bytes_recv += r;

		/**
		 * @brief Update receive timestamp in ProxySQL_Poll for PostgreSQL activity tracking
		 *
		 * This usage pattern demonstrates how ProxySQL_Poll is used for PostgreSQL activity monitoring:
		 * - Updates the last receive timestamp in the poll entry for timeout management
		 * - Called after successful data reception to track connection activity
		 * - Uses the stored poll_fds_idx for direct array access (O(1) operation)
		 *
		 * Usage pattern: if (mypolls) mypolls->last_recv[poll_fds_idx] = sess->thread->curtime
		 * - mypolls: Check if data stream is registered with a poll instance
		 * - last_recv[poll_fds_idx]: Update the receive timestamp for this data stream
		 * - sess->thread->curtime: Current timestamp from the thread
		 *
		 * Called during: After receiving data on the PostgreSQL data stream
		 * Purpose: Enable timeout management and connection activity monitoring
		 *
		 * Note: This timestamp is used by the idle connection timeout system to detect
		 *       inactive PostgreSQL connections that should be closed.
		 */
		if (mypolls) mypolls->last_recv[poll_fds_idx] = sess->thread->curtime;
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
// used here. Until then the packet must stay alive and buffer must keep pointing
// at it; this function is the single place that returns the queue to its owned
// ring.
//
// Ownership: the borrowed packet came from PSarrayOUT and is owned by the queue
// from the borrow until this release. Once fully accepted, record it in the
// optional data packet history, which also frees it when history is disabled,
// then restore the owned ring. Must not run before the span is drained, or
// send() would read freed memory.
static void release_borrowed_out_span(PgSQL_Data_Stream* ds) {
	pgsql_queue_t& q = ds->queueOUT;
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

int PgSQL_Data_Stream::write_to_net() {
	int bytes_io = 0;
	int send_error = 0;
	int s = queue_data(queueOUT);
	int n;
	if (encrypted) {
		//proxy_info("Data in write buffer: %d bytes\n", s);
	}
	if (s == 0) {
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
		bytes_io = SSL_write(ssl, queue_r_ptr(queueOUT), s);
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
			} while (n > 0);
		}
		proxy_debug(PROXY_DEBUG_NET, 7, "Session=%p, Datastream=%p: current ssl_write_len is %lu bytes\n", sess, this, ssl_write_len);
		if (ssl_write_len) {
			n = write(fd, ssl_write_buf, ssl_write_len);
			proxy_debug(PROXY_DEBUG_NET, 7, "Session=%p, Datastream=%p: write() wrote %d bytes in FD %d\n", sess, this, n, fd);
			//proxy_info("Calling write() on SSL: %d\n", n);
			if (n > 0) {
				if ((size_t)n < ssl_write_len) {
					memmove(ssl_write_buf, ssl_write_buf + n, ssl_write_len - n);
				}
				ssl_write_len -= n;
				if (ssl_write_len) {
					ssl_write_buf = (char*)realloc(ssl_write_buf, ssl_write_len);
				}
				else {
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
			}
			else {
				int myds_errno = errno;
				if (n == 0 || (n == -1 && myds_errno != EINTR && myds_errno != EAGAIN)) {
					shut_soft();
					return 0;
				}
				// SSL_write may already have consumed plaintext. EAGAIN/EINTR
				// defer only the ciphertext flush; account for that plaintext
				// below so a retry cannot encrypt and send it a second time.
			}
		}
	}
	else {
#ifdef __APPLE__
		bytes_io = send(fd, queue_r_ptr(queueOUT), s, 0);
#else
		bytes_io = send(fd, queue_r_ptr(queueOUT), s, MSG_NOSIGNAL);
#endif
		if (bytes_io < 0) send_error = errno;
		proxy_debug(PROXY_DEBUG_NET, 7, "Session=%p, Datastream=%p: send() wrote %d bytes in FD %d\n", sess, this, bytes_io, fd);
	}
	if (encrypted) {
		//proxy_info("bytes_io: %d\n", bytes_io);
	}
	//VALGRIND_ENABLE_ERROR_REPORTING;
	if (bytes_io < 0) {
		if (encrypted == false) {
			// Readiness is a snapshot, not a reservation of socket capacity.
			// A previous send in this pass can consume it; retain queued bytes
			// and let POLLOUT retry instead of closing a healthy slow client.
			if (send_error != EINTR && send_error != EAGAIN && send_error != EWOULDBLOCK)
				shut_soft();
		}
		else {
			int ssl_ret = SSL_get_error(ssl, bytes_io);
			if (ssl_ret != SSL_ERROR_WANT_READ && ssl_ret != SSL_ERROR_WANT_WRITE) shut_soft();
		}
	}
	else {
		queue_r(queueOUT, bytes_io);
#ifdef PROXYSQL31
		release_borrowed_out_span(this);
#endif
		/**
		 * @brief Update send timestamp in ProxySQL_Poll for PostgreSQL activity tracking
		 *
		 * This usage pattern demonstrates how ProxySQL_Poll is used for PostgreSQL activity monitoring:
		 * - Updates the last send timestamp in the poll entry for timeout management
		 * - Called after successful data transmission to track connection activity
		 * - Uses the stored poll_fds_idx for direct array access (O(1) operation)
		 *
		 * Usage pattern: if (mypolls) mypolls->last_sent[poll_fds_idx] = sess->thread->curtime
		 * - mypolls: Check if data stream is registered with a poll instance
		 * - last_sent[poll_fds_idx]: Update the send timestamp for this data stream
		 * - sess->thread->curtime: Current timestamp from the thread
		 *
		 * Called during: After sending data on the PostgreSQL data stream
		 * Purpose: Enable timeout management and connection activity monitoring
		 *
		 * Note: This timestamp is used by the idle connection timeout system to detect
		 *       inactive PostgreSQL connections that should be closed.
		 */
		if (mypolls) mypolls->last_sent[poll_fds_idx] = sess->thread->curtime;
		bytes_info.bytes_sent += bytes_io;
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

static constexpr int PGSQL_WRITEV_MAX_IOV = 64;

struct PgSQL_WriteVView {
	struct iovec iov[PGSQL_WRITEV_MAX_IOV];
	int iovcnt = 0;
	size_t total = 0;
};

/**
 * @brief Move a frontend stream that finished authentication out of
 *        STATE_CLIENT_AUTH_OK before the first direct send.
 *
 * The buffered writer performs this transition when it removes the first
 * packet from PSarrayOUT; the direct path bypasses that removal, so it has to
 * make the same transition itself, clearing the connection compression status
 * exactly like the buffered path does for a plaintext frontend.
 */
static void prepare_direct_frontend_stream(PgSQL_Data_Stream* myds) {
	if (!myds || myds->DSS != STATE_CLIENT_AUTH_OK) return;

	myds->DSS = STATE_SLEEP;
	if (myds->myconn) {
		myds->myconn->set_status(false, STATUS_PGSQL_CONNECTION_COMPRESSION);
	}
}

bool PgSQL_Data_Stream::can_writev_direct() const {
	if (!pgsql_thread___writev_direct && write_head_partial == 0) return false;
	if (active == 0 || net_failure || fd <= 0) return false;
	if (encrypted) return false;
	if (myds_type != MYDS_FRONTEND) return false;
	if (DSS != STATE_SLEEP && DSS != STATE_CLIENT_AUTH_OK) return false;
	if (sess == nullptr || sess->session_type != PROXYSQL_SESSION_PGSQL) return false;
	if (sess->mirror) return false;
	if (mypolls == nullptr || poll_fds_idx < 0) return false;
	if (PSarrayOUT == nullptr || PSarrayOUT->len == 0) return false;
	if (queue_data(queueOUT) != 0) return false;
	if (queueOUT.partial != 0 || queueOUT.pkt.ptr != nullptr) return false;
	return true;
}

bool PgSQL_Data_Stream::should_writev_direct() const {
	if (!writev_batch_ready()) return false;
	return can_writev_direct();
}

bool PgSQL_Data_Stream::writev_batch_ready() const {
	if (write_head_partial != 0) return true;
	if (PSarrayOUT == nullptr || PSarrayOUT->len == 0) return false;

	size_t pending = 0;
	unsigned int packets = 0;
	for (unsigned int i = 0; i < PSarrayOUT->len; ++i) {
		const PtrSize_t* pkt = PSarrayOUT->index(i);
		if (!pkt) continue;
		++packets;
		if (packets >= 2) {
			return true;
		}
		if (pkt->size > QUEUE_T_DEFAULT_SIZE ||
				pending > QUEUE_T_DEFAULT_SIZE - pkt->size) {
			return true;
		}
		pending += pkt->size;
	}
	return false;
}

static bool build_writev_view(
	PgSQL_Data_Stream* myds,
	size_t byte_budget,
	PgSQL_WriteVView& view) {
	if (!myds || !myds->PSarrayOUT || myds->PSarrayOUT->len == 0) return false;
	if (byte_budget == 0) {
		byte_budget = QUEUE_T_DEFAULT_SIZE;
		// A front packet larger than the budget would be sliced into
		// budget-sized sendmsg() pieces, while the buffered writer sends a
		// packet larger than its ring as one borrowed span, whole, in a
		// single send(). Never slice finer than that: take the whole front
		// packet, so the direct path cannot cost more syscalls than the
		// buffered one for the same result.
		const PtrSize_t* front = myds->PSarrayOUT->index(0);
		const size_t front_len = front->size - myds->write_head_partial;
		if (front_len > byte_budget) byte_budget = front_len;
	}

	for (unsigned int i = 0;
			i < myds->PSarrayOUT->len && view.iovcnt < PGSQL_WRITEV_MAX_IOV &&
			view.total < byte_budget; ++i) {
		PtrSize_t* pkt = myds->PSarrayOUT->index(i);
		const size_t offset = (i == 0) ? myds->write_head_partial : 0;
		if (offset >= pkt->size) return false;

		size_t len = pkt->size - offset;
		const size_t remaining_budget = byte_budget - view.total;
		if (len > remaining_budget) len = remaining_budget;
		if (len == 0) break;

		view.iov[view.iovcnt].iov_base = static_cast<unsigned char*>(pkt->ptr) + offset;
		view.iov[view.iovcnt].iov_len = len;
		view.total += len;
		++view.iovcnt;
	}
	return view.iovcnt > 0;
}

static unsigned int apply_accepted_write_bytes(
	PgSQL_Data_Stream* myds,
	size_t bytes) {
	unsigned int full_packets = 0;
	while (bytes > 0 && myds->PSarrayOUT && full_packets < myds->PSarrayOUT->len) {
		PtrSize_t* pkt = myds->PSarrayOUT->index(full_packets);
		const size_t offset = (full_packets == 0) ?
			myds->write_head_partial : 0;
		const size_t remaining = pkt->size - offset;
		if (bytes < remaining) {
			myds->write_head_partial = offset + bytes;
			bytes = 0;
			break;
		}

		bytes -= remaining;
		add_to_data_packet_history_without_alloc(
			myds->data_packets_history_OUT, pkt->ptr, pkt->size);
		myds->write_head_partial = 0;
		++myds->pkts_sent;
		++full_packets;
	}

	if (full_packets > 0) {
		myds->PSarrayOUT->remove_index_range(0, full_packets);
	}
	return full_packets;
}

int PgSQL_Data_Stream::writev_to_net_poll(size_t byte_budget) {
	if (!writev_batch_ready()) {
		return 0;
	}
	if (!can_writev_direct()) {
		return 0;
	}
	return writev_to_net_poll_unchecked(byte_budget);
}

int PgSQL_Data_Stream::writev_to_net_poll_unchecked(size_t byte_budget) {
	PgSQL_WriteVView view;
	if (!build_writev_view(this, byte_budget, view)) {
		return 0;
	}
	if (write_head_partial == 0) {
		prepare_direct_frontend_stream(this);
	}

	struct msghdr msg {};
	msg.msg_iov = view.iov;
	msg.msg_iovlen = static_cast<size_t>(view.iovcnt);
#ifdef __APPLE__
	const int flags = 0;
#else
	const int flags = MSG_NOSIGNAL;
#endif
	const ssize_t bytes_io = sendmsg(fd, &msg, flags);
	if (bytes_io < 0) {
		const int myds_errno = errno;
		if (myds_errno == EINTR || myds_errno == EAGAIN || myds_errno == EWOULDBLOCK) {
			set_pollout();
			return -1;
		}
		shut_soft();
		return 0;
	}
	if (bytes_io == 0) {
		set_pollout();
		return 0;
	}

	const size_t accepted = static_cast<size_t>(bytes_io);
	const unsigned int full_packets = apply_accepted_write_bytes(this, accepted);

	if (mypolls && sess && sess->thread) {
		mypolls->last_sent[poll_fds_idx] = sess->thread->curtime;
	}
	bytes_info.bytes_sent += accepted;
	if (sess && sess->thread) {
		sess->thread->status_variables.stvar[st_var_queries_frontends_bytes_sent] += accepted;
	}
	set_pollout();
	return static_cast<int>(accepted);
}

// True when the client still has output to send. This covers all three states
// of the send path:
//   - queue_data(queueOUT): bytes queued in the ring, or a borrowed span that
//     is still in flight (head > tail);
//   - queueOUT.partial: a packet that is still being copied into the ring. Once
//     the ring drains, queue_data() is 0 but the rest of the packet is still
//     pending, so callers must not treat the client as idle;
//   - PSarrayOUT->len: packets not staged yet, or a packet the direct writev
//     path is still resuming byte for byte after a short write.
bool PgSQL_Data_Stream::available_data_out() {
	int buflen = queue_data(queueOUT);
#ifdef PROXYSQL31
	if (buflen || queueOUT.partial || PSarrayOUT->len) {
#else
	if (buflen || PSarrayOUT->len) {
#endif
		return true;
	}
	return false;
}

void PgSQL_Data_Stream::remove_pollout() {
	if (!mypolls || poll_fds_idx < 0) return;
	struct pollfd* _pollfd;
	_pollfd = &mypolls->fds[poll_fds_idx];
	_pollfd->events = 0;
}

void PgSQL_Data_Stream::set_pollout() {
	if (!mypolls || poll_fds_idx < 0) return;
	struct pollfd* _pollfd;
	_pollfd = &mypolls->fds[poll_fds_idx];
	if (DSS > STATE_MARIADB_BEGIN && DSS < STATE_MARIADB_END) {
		_pollfd->events = myconn->wait_events;
	}
	else {
		_pollfd->events = POLLIN;
		//if (PSarrayOUT->len || available_data_out() || queueOUT.partial || (encrypted && !SSL_is_init_finished(ssl))) {
		if (PSarrayOUT->len || available_data_out() || queueOUT.partial) {
			_pollfd->events |= POLLOUT;
		}
		if (encrypted) {
			if (ssl_write_len || BIO_number_written(wbio_ssl) > BIO_number_read(wbio_ssl)) {
				_pollfd->events |= POLLOUT;
			}
			else {
#ifdef PROXYSQL31
				if (!ssl_handshake_is_complete()) {
#else
				if (!SSL_is_init_finished(ssl)) {
#endif
					//proxy_info("SSL_is_init_finished NOT completed\n");
					if (do_ssl_handshake() == PGSQL_SSLSTATUS_FAIL) {
						//proxy_info("SSL_is_init_finished failed!!\n");
						shut_soft();
						return;
					}
#ifdef PROXYSQL31
					if (!ssl_handshake_is_complete()) {
#else
					if (!SSL_is_init_finished(ssl)) {
#endif
						//proxy_info("SSL_is_init_finished yet NOT completed\n");
						return;
					}
					_pollfd->events |= POLLOUT;
				}
				else {
					//proxy_info("SSL_is_init_finished completed\n");
				}
			}
		}
	}
	proxy_debug(PROXY_DEBUG_NET, 1, "Session=%p, DataStream=%p -- Setting poll events %d for FD %d , DSS=%d , myconn=%p\n", sess, this, _pollfd->events, fd, DSS, myconn);
}

int PgSQL_Data_Stream::write_to_net_poll() {
	int rc = 0;
	if (active == 0) return rc;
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
#ifdef PROXYSQL31
		if (!ssl_handshake_is_complete()) {
#else
		if (!SSL_is_init_finished(ssl)) {
#endif
			//proxy_info("SSL_is_init_finished completed: NO!\n");
			if (do_ssl_handshake() == PGSQL_SSLSTATUS_FAIL) {
				//proxy_info("SSL_is_init_finished failed!!\n");
				shut_soft();
				return -1;
			}
		}
		else {
			//proxy_info("SSL_is_init_finished completed: YES\n");
		}
		/*
				if (!SSL_is_init_finished(ssl)) {
					proxy_info("SSL_is_init_finished completed: NO!\n");
					if (fd>0 && sess->session_type == PROXYSQL_SESSION_PGSQL) {
						set_pollout();
						return 0;
					}
				}
		*/
		//proxy_info("ssl_write_len: %u\n", ssl_write_len);
		if (ssl_write_len) {
			int n = write(fd, ssl_write_buf, ssl_write_len);
			//proxy_info("Calling write() on SSL: %d\n", n);
			if (n > 0) {
				if ((size_t)n < ssl_write_len) {
					memmove(ssl_write_buf, ssl_write_buf + n, ssl_write_len - n);
				}
				ssl_write_len -= n;
				if (ssl_write_len) {
					ssl_write_buf = (char*)realloc(ssl_write_buf, ssl_write_len);
				}
				else {
					free(ssl_write_buf);
					ssl_write_buf = NULL;
				}
				//proxy_info("new ssl_write_len: %u\n", ssl_write_len);
				if (ssl_write_len) {
					return n; // stop here
				}
				else {
					rc = n; // and continue
				}
			}
			else {
				int myds_errno = errno;
				if (n == 0 || (n == -1 && myds_errno != EINTR && myds_errno != EAGAIN)) {
					shut_soft();
					return 0;
				}
				else {
					return -1;
				}
			}
		}
	}
	if (should_writev_direct()) {
		return writev_to_net_poll_unchecked(0);
	}
	proxy_debug(PROXY_DEBUG_NET, 1, "Session=%p, DataStream=%p --\n", sess, this);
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
		if (sess->session_type == PROXYSQL_SESSION_PGSQL) {
#ifndef PROXYSQL31
			if (poll_fds_idx > -1) {
#endif
			if (net_failure == false)
				rc += write_to_net();
#ifndef PROXYSQL31
			}
#endif
		}
		else {
			rc += write_to_net();
		}
	}
	if (fd > 0 && sess->session_type == PROXYSQL_SESSION_PGSQL) {
		// PROXYSQL_SESSION_PGSQL is a requirement, because it uses threads pool
		// the other session types do not
		set_pollout();
	}
	return rc;
}

int PgSQL_Data_Stream::read_pkts() {
	int rc = 0;
	int r = 0;
	while ((r = buffer2array())) rc += r;
	return rc;
}

/*
 * Move packets from PSarrayOUT into the output send span.
 *
 * Two modes:
 *
 *   Staging (buffer == storage)
 *       Copy packet bytes into the owned ring until it is full or PSarrayOUT is
 *       empty. This is used for ordinary protocol chatter. A packet larger than
 *       the ring is copied across several calls, with queueOUT.partial tracking
 *       progress.
 *
 *   Borrowing (buffer != storage)
 *       If the ring is empty and the next packet is larger than the ring, point
 *       buffer/size at the packet and publish it as a single span. No copy is
 *       made; the packet now belongs to the queue and is freed by
 *       release_borrowed_out_span() after send()/SSL_write() accepts it. This is
 *       the normal case for a 32 KiB result slab.
 *
 * Invariants:
 *   - Borrowing only happens when queue_data(queueOUT) == 0, so the ring and the
 *     packet are never interleaved in one span.
 *   - A packet that does not fit is left in PSarrayOUT until the ring has
 *     drained; the guard below exits before assigning it.
 *   - While a span is borrowed this function does nothing (early return). The
 *     caller's writeout() loop drains the existing span first.
 *
 * Return value is the number of bytes made available this call (the span length
 * when borrowing). array2buffer_full() loops until it returns 0. Callers do not
 * otherwise interpret the value.
 */
int PgSQL_Data_Stream::array2buffer() {
	// A direct writev send already handed the front of PSarrayOUT[0] to the
	// kernel; the buffered path does not know about the partially sent packet
	// and would resend it from the start. Only the direct path may resume it.
	if (write_head_partial != 0) {
		return 0;
	}
	int ret = 0;
	unsigned int idx = 0;
	bool cont = true;
	if (sess) {
		if (sess->mirror == true) { // if this is a mirror session, just empty it
			idx = PSarrayOUT->len;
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
		if (queue_available(queueOUT) == 0) {
			goto __exit_array2buffer;
		}
		if (queueOUT.partial == 0) { // read a new packet
			if (PSarrayOUT->len - idx) {
				proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . DataStream: %p -- Removing a packet from array\n", sess, this);
#ifdef PROXYSQL31
				// A packet that does not fit in storage is sent in place, but only
				// once the ring is empty. Leave it queued until then.
				{
					PtrSize_t* next = PSarrayOUT->index(idx);
					if (next->size > queueOUT.capacity && queue_data(queueOUT) != 0) {
						goto __exit_array2buffer;
					}
				}
#endif
				if (queueOUT.pkt.ptr) {
					//l_free(queueOUT.pkt.size,queueOUT.pkt.ptr);
					add_to_data_packet_history_without_alloc(data_packets_history_OUT, queueOUT.pkt.ptr, queueOUT.pkt.size);
					queueOUT.pkt.ptr = NULL;
				}
				
				memcpy(&queueOUT.pkt, PSarrayOUT->index(idx), sizeof(PtrSize_t));
				idx++;

				if (DSS == STATE_CLIENT_AUTH_OK) {
					DSS = STATE_SLEEP;

					//explicitly disable compression
					//myconn->options.compression_min_length = 0;
					myconn->set_status(false, STATUS_PGSQL_CONNECTION_COMPRESSION);
				}
				
#ifdef DEBUG
				{ __dump_pkt(__func__, (unsigned char*)queueOUT.pkt.ptr, queueOUT.pkt.size); }
#endif
#ifdef PROXYSQL31
				// Ring is empty and this packet does not fit in it.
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
			}
			else {
				cont = false;
				continue;
			}
		}
		int b = (queue_available(queueOUT) > (queueOUT.pkt.size - queueOUT.partial) ? (queueOUT.pkt.size - queueOUT.partial) : queue_available(queueOUT));
		//VALGRIND_DISABLE_ERROR_REPORTING;
		memcpy(queue_w_ptr(queueOUT), (unsigned char*)queueOUT.pkt.ptr + queueOUT.partial, b);
		//VALGRIND_ENABLE_ERROR_REPORTING;
		queue_w(queueOUT, b);
		proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . DataStream: %p -- Copied %d bytes into send buffer\n", sess, this, b);
		queueOUT.partial += b;
		ret = b;
		if (queueOUT.partial == queueOUT.pkt.size) {
			if (queueOUT.pkt.ptr) {
				//l_free(queueOUT.pkt.size,queueOUT.pkt.ptr);
				add_to_data_packet_history_without_alloc(data_packets_history_OUT, queueOUT.pkt.ptr, queueOUT.pkt.size);
				queueOUT.pkt.ptr = NULL;
			}
			proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . DataStream: %p -- Packet completely written into send buffer\n", sess, this);
			queueOUT.partial = 0;
			pkts_sent += 1;
		}
	}
__exit_array2buffer:
	if (idx) {
		PSarrayOUT->remove_index_range(0, idx);
	}
	return ret;
}

unsigned char* PgSQL_Data_Stream::copy_array_to_buffer(PtrSizeArray* resultset, size_t resultset_length,
	bool del) {
	unsigned int i;
	unsigned int l = 0;
	unsigned char* mybuff = (unsigned char*)l_alloc(resultset_length);
	PtrSize_t* ps;
	for (i = 0; i < resultset->len; i++) {
		ps = resultset->index(i);
		memcpy(mybuff + l, ps->ptr, ps->size);
		if (del) l_free(ps->size, ps->ptr);
		l += ps->size;
	}
	return mybuff;
};

static inline uint32_t get_uint32(const unsigned char* ptr) {
	return (static_cast<uint32_t>(ptr[0]) << 24) |
		(static_cast<uint32_t>(ptr[1]) << 16) |
		(static_cast<uint32_t>(ptr[2]) << 8) |
		static_cast<uint32_t>(ptr[3]);
}

void PgSQL_Data_Stream::copy_buffer_to_resultset(PtrSizeArray* resultset, unsigned char* ptr, uint64_t size, 
	char current_transaction_state) {
	unsigned char* current_ptr = ptr;
	unsigned char* buffer = NULL;
	uint32_t data_len;
	uint32_t buffer_len;
	uint32_t remaining_space;

	while (current_ptr < ptr + size) {
		uint8_t packet_type = *current_ptr; // read packet type (unused in the code)
		// Read 4-byte length
		/*unsigned int a = current_ptr[read_pos++];
		unsigned int b = current_ptr[read_pos++];
		unsigned int c = current_ptr[read_pos++];
		unsigned int d = current_ptr[read_pos++];
		const uint32_t packet_length = (a << 24) | (b << 16) | (c << 8) | d;
		*/
		data_len = get_uint32(current_ptr + 1 /*skip type*/) + 1; // total space needed, including type

		// Handle buffer space
		if (buffer) {
			if (remaining_space < data_len) {
				// Insufficient space, add buffer to resultset
				resultset->add(buffer, buffer_len - remaining_space);
				buffer = NULL;
			}
		}

		// Allocate new buffer if needed
		if (buffer == NULL) {
			// Set buffer size depending on available space
			if (current_ptr + RESULTSET_BUFLEN_DS_1M <= ptr + size) {
				buffer_len = RESULTSET_BUFLEN_DS_1M;
			}
			else {
				buffer_len = RESULTSET_BUFLEN_DS_16K;
			}

			// Ensure buffer is large enough for the current packet
			if (data_len > buffer_len) {
				buffer_len = data_len;
			}

			buffer = (unsigned char*)malloc(buffer_len);
			remaining_space = buffer_len;
		}

		// Copy data to buffer
		memcpy((unsigned char*)buffer + (buffer_len - remaining_space), current_ptr, data_len);
		remaining_space -= data_len;
		current_ptr += data_len;

		if (packet_type == 'Z') {
			// if packet is a 'Z' packet (Ready Packet), we need to overwrite trasaction state
			*(buffer + (buffer_len - remaining_space) - 1) = current_transaction_state;
		}
	}
	// Add the last buffer to the resultset, if any
	if (buffer) {
		resultset->add(buffer, buffer_len - remaining_space);
	}
}

int PgSQL_Data_Stream::array2buffer_full() {
	// Leave the packets in PSarrayOUT when the direct path will send them:
	// copying them into queueOUT first would defeat the zero-copy send.
	if (should_writev_direct()) {
		return 0;
	}
	int rc = 0;
	int r = 0;
	while ((r = array2buffer())) rc += r;
	return rc;
}

// Borrow the backend's TLS so this stream can relay raw bytes during fast
// forward. Its transport is displaced by memory buffers because this side does
// its own recv() and send(). release_backend_tls() puts it back.
bool PgSQL_Data_Stream::adopt_backend_tls() {
	// Nothing to borrow is not a failure: a plaintext backend relays as it is.
	if (myconn == NULL || ssl != NULL) return true;
	if (myconn->is_connected() == false || myconn->get_pg_ssl_in_use() == 0) return true;
	if (myconn->saved_backend_rbio != NULL || myconn->saved_backend_wbio != NULL) {
		// A previous borrower never gave it back. Overwriting would lose it, so
		// refuse and make sure the connection is destroyed rather than pooled.
		proxy_error("Backend TLS transport was never released by a previous relay. Not reusing this connection. Session=%p, DataStream=%p\n", (void*)sess, (void*)this);
		myconn->healthy = false;
		myconn->reusable = false;
		return false;
	}
	SSL* ssl_obj = myconn->get_pg_ssl_object();
	if (ssl_obj == NULL) {
		// Relaying without an SSL object would put plaintext on an encrypted
		// socket, so refuse and drop the connection.
		proxy_error("Backend reports TLS in use but exposes no SSL object. Not relaying. Session=%p, DataStream=%p\n", (void*)sess, (void*)this);
		myconn->healthy = false;
		myconn->reusable = false;
		return false;
	}
#ifdef PROXYSQL31
	tls13_handshake_complete = false;
#endif
	encrypted = true;
	ssl = ssl_obj;
	if (myconn->native_mode) {
		// The native path built this SSL with two memory BIOs and keeps reading and
		// writing through those same pointers. Share them rather than installing a
		// pair here: SSL_set_bio() would free the ones still in use, and the next
		// query on the connection would touch freed memory. Nothing is displaced,
		// so there is nothing for release_backend_tls() to put back.
		assert(myconn->native_rbio != NULL && myconn->native_wbio != NULL);
		rbio_ssl = myconn->native_rbio;
		wbio_ssl = myconn->native_wbio;
		return true;
	}
	backend_tls_adopted = true;
	// libpq's BIO carries the PGconn as app data and cannot be rebuilt from out
	// here, so hold a reference: SSL_set_bio() frees whatever it replaces.
	myconn->saved_backend_rbio = SSL_get_rbio(ssl);
	myconn->saved_backend_wbio = SSL_get_wbio(ssl);
	if (myconn->saved_backend_rbio) BIO_up_ref(myconn->saved_backend_rbio);
	if (myconn->saved_backend_wbio && myconn->saved_backend_wbio != myconn->saved_backend_rbio) {
		BIO_up_ref(myconn->saved_backend_wbio);
	}
	rbio_ssl = BIO_new(BIO_s_mem());
	wbio_ssl = BIO_new(BIO_s_mem());
	if (rbio_ssl == NULL || wbio_ssl == NULL) {
		// Installing a half-built pair would leave the relay without a transport.
		// Give the saved references back and refuse, so nothing is left displaced.
		proxy_error("Cannot allocate the memory BIOs for a fast forward relay. Session=%p, DataStream=%p\n", (void*)sess, (void*)this);
		if (rbio_ssl) BIO_free(rbio_ssl);
		if (wbio_ssl) BIO_free(wbio_ssl);
		rbio_ssl = NULL;
		wbio_ssl = NULL;
		if (myconn->saved_backend_wbio && myconn->saved_backend_wbio != myconn->saved_backend_rbio) {
			BIO_free(myconn->saved_backend_wbio);
		}
		if (myconn->saved_backend_rbio) BIO_free(myconn->saved_backend_rbio);
		myconn->saved_backend_rbio = NULL;
		myconn->saved_backend_wbio = NULL;
		ssl = NULL;
		encrypted = false;
		backend_tls_adopted = false;
		myconn->healthy = false;
		myconn->reusable = false;
		return false;
	}
	SSL_set_bio(ssl, rbio_ssl, wbio_ssl);
	return true;
}

// Bytes the relay never delivered leave the TLS stream out of step, so the connection is
// destroyed rather than pooled: nothing else will ever send them. Only the stream's own
// partial write counts on a native borrow -- there the BIOs belong to the connection, whose
// next read and next flush still deliver whatever is left sitting in them.
void PgSQL_Data_Stream::refuse_reuse_on_stranded_tls() {
	const int unread = (backend_tls_adopted && rbio_ssl) ? BIO_pending(rbio_ssl) : 0;
	const int unsent = (backend_tls_adopted && wbio_ssl) ? BIO_pending(wbio_ssl) : 0;
	const unsigned long stranded = (unsigned long)(unsent > 0 ? unsent : 0) + (unsigned long)ssl_write_len;
	if (unread <= 0 && stranded == 0) return;
	const PgSQL_SrvC* srv = myconn->parent;
	proxy_warning("Backend TLS left %d unread and %lu undelivered bytes leaving fast forward mode; not reusing this connection. hostgroup=%d backend=%s:%d Session=%p\n",
		(unread > 0 ? unread : 0), stranded,
		((srv && srv->myhgc) ? (int)srv->myhgc->hid : -1),
		((srv && srv->address) ? srv->address : "?"),
		(srv ? srv->port : 0), (void*)sess);
	myconn->healthy = false;
	myconn->reusable = false;
}

// Undo adopt_backend_tls(), while the connection is still attached. Without it
// libpq keeps writing into our buffers and the next query never reaches the
// backend, in this session or in whichever one gets the connection next.
void PgSQL_Data_Stream::release_backend_tls() {
#ifdef PROXYSQL31
	tls13_handshake_complete = false;
#endif
	if (backend_tls_adopted == false) {
		if (myconn != NULL && myconn->native_mode && ssl != NULL) {
			// A native borrow shares the connection's own BIOs, so there is nothing to
			// hand back. The stream still has to stop claiming the TLS: leaving these
			// set makes the next query on this session take the encrypted path for a
			// transport the connection is driving itself. The BIO pointers stay as the
			// connection owns them.
			// Still check whether the relay stopped mid-TLS-record: the connection's
			// writer looks only at its own buffer and never sends what was left here.
			refuse_reuse_on_stranded_tls();
			// This buffer belongs to the stream, not the connection, and nothing else frees it.
			if (ssl_write_buf) {
				free(ssl_write_buf);
				ssl_write_buf = NULL;
			}
			ssl_write_len = 0;
			encrypted = false;
			ssl = NULL;
		}
		return; // nothing was borrowed here
	}
	if (myconn == NULL || ssl == NULL || myconn->saved_backend_rbio == NULL) {
		// Cannot hand it back, but our side is still cleared below: leaving 'encrypted'
		// set would make ~PgSQL_Data_Stream() SSL_free() the connection's own SSL, which
		// libpq frees again at PQfinish(). The connection keeps the saved reference, and
		// is destroyed rather than pooled.
		proxy_error("Cannot restore the backend TLS transport. Session=%p, DataStream=%p\n", (void*)sess, (void*)this);
		if (myconn) { myconn->healthy = false; myconn->reusable = false; }
	} else {
		refuse_reuse_on_stranded_tls();
		// Frees the memory pair and takes back the reference held since adopt.
		SSL_set_bio(ssl, myconn->saved_backend_rbio,
			(myconn->saved_backend_wbio ? myconn->saved_backend_wbio : myconn->saved_backend_rbio));
		myconn->saved_backend_rbio = NULL;
		myconn->saved_backend_wbio = NULL;
	}
	// Ciphertext a partial write left behind belongs to the connection we are
	// giving up; it must not leak into whatever this stream is used for next.
	if (ssl_write_buf) {
		free(ssl_write_buf);
		ssl_write_buf = NULL;
	}
	ssl_write_len = 0;
	rbio_ssl = NULL;
	wbio_ssl = NULL;
	ssl = NULL;
	encrypted = false;
	backend_tls_adopted = false;
}

int PgSQL_Data_Stream::assign_fd_from_pgsql_conn() {
	assert(myconn);
	//proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, myds=%p, oldFD=%d, newFD=%d\n", this->sess, this, fd, myconn->myconn.net.fd);
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, myds=%p, oldFD=%d, newFD=%d\n", this->sess, this, fd, myconn->fd);
	fd = myconn->fd;
	return fd;
}

void PgSQL_Data_Stream::unplug_backend() {
	DSS = STATE_NOT_INITIALIZED;
	myconn = NULL;
	myds_type = MYDS_BACKEND_NOT_CONNECTED;
	// Idle-backend pings can complete or fail before poll registration,
	// leaving mypolls == NULL with no poll entry to remove. Calling a member
	// through NULL is undefined even when poll_fds_idx == -1; this caused
	// crashes in v3.0.12. See https://github.com/sysown/proxysql/pull/6626.
	if (mypolls) mypolls->remove_index_fast(poll_fds_idx);
	mypolls = NULL;
	fd = 0;
}

void PgSQL_Data_Stream::set_net_failure() {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, myds=%p , myds_type:%d\n", this->sess, this, myds_type);
#ifdef DEBUG
	if (myds_type != MYDS_FRONTEND) {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, myds=%p , myds_type:%d not frontend\n", this->sess, this, myds_type);
	}
#endif /* DEBUG */
	net_failure = true;
}

void PgSQL_Data_Stream::setDSS_STATE_QUERY_SENT_NET() {
	proxy_debug(PROXY_DEBUG_MYSQL_CONNECTION, 5, "Sess=%p, myds=%p\n", this->sess, this);
	DSS = STATE_QUERY_SENT_NET;
}

void PgSQL_Data_Stream::return_MySQL_Connection_To_Pool() {
	PgSQL_Connection* mc = myconn;
	mc->last_time_used = sess->thread->curtime;
	// before detaching, check if last_HG_affected_rows matches . if yes, set it back to -1
	if (mybe) {
		if (mybe->hostgroup_id == sess->last_HG_affected_rows) {
			sess->last_HG_affected_rows = -1;
		}
	}
	const bool too_many_stmts = mc->local_stmts->get_num_backend_stmts() > (unsigned int)GloPTH->variables.max_stmts_per_connection;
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
	} else if (sess->status != PINGING_SERVER && too_many_stmts) {
		sess->create_new_session_and_reset_connection(this);
	} else {
		detach_connection();
		unplug_backend();
#ifdef STRESSTEST_POOL
		PgHGM->push_MyConn_to_pool(mc);  // #644
#else
		sess->thread->push_MyConn_local(mc, sess);
#endif
	}
}

void PgSQL_Data_Stream::free_pgsql_real_query() {
	if (pgsql_real_query.QueryPtr) {
		pgsql_real_query.end();
	}
}

void PgSQL_Data_Stream::destroy_queues() {
	queue_destroy(queueIN);
	queue_destroy(queueOUT);
}

void PgSQL_Data_Stream::destroy_MySQL_Connection_From_Pool(bool sq) {
	PgSQL_Connection* mc = myconn;
	PgSQL_SrvC* mysrvc = mc->parent;
	// This arm ends in PgSQL_Connection::reset(), which clears 'reusable' and pools the
	// connection. An unhealthy one must not take it: the transport is fine and
	// PQtransactionStatus() reports idle, so no other condition here can reject it.
	// Nor may a connection still holding a group's unsynced work (a client gone after a Flush): the
	// reset would end that work with a Sync, committing it. It is closed, which rolls it back.
	if (sq && mysrvc->status == MYSQL_SERVER_STATUS_ONLINE && mc->is_pipeline_active() == false &&
		mc->healthy == true &&
		mc->is_expired(sess->thread->curtime) == false &&
		mc->async_state_machine == ASYNC_IDLE &&
		mc->is_connection_in_reusable_state() == true) {
		proxy_debug(PROXY_DEBUG_MYSQL_CONNPOOL, 7, "Trying to reset PgSQL_Connection %p, server %s:%d\n", mc, mysrvc->address, mysrvc->port);
		sess->create_new_session_and_reset_connection(this);
	} else {
		if (sq && mc->is_pipeline_active()) {
			// The expected way out for a client gone after a Flush, so not a warning; traced for debugging.
			proxy_debug(PROXY_DEBUG_MYSQL_CONNPOOL, 5, "Closing PgSQL_Connection %p, server %s:%d: it holds unsynced extended-query work, which closing rolls back\n",
				mc, mysrvc->address, mysrvc->port);
		}
		mc->last_time_used = sess->thread->curtime;
		mc->send_quit = sq;
		detach_connection();
		unplug_backend();
		PgHGM->destroy_MyConn_from_pool(mc);
	}
}

bool PgSQL_Data_Stream::data_in_rbio() {
	if (BIO_number_written(rbio_ssl) > BIO_number_read(rbio_ssl)) {
		return true;
	}
	return false;
}

void PgSQL_Data_Stream::reset_connection() {
	if (myconn) {
		// 'healthy' mirrors the same guard on the MySQL side (MySQL_Data_Stream::reset_connection)
		// A session torn down while still in fast forward (a COPY in progress) relayed the backend's
		// bytes without parsing them, so the connection's own state is still the one from before the
		// relay. The backend may have closed, or may still be streaming COPY data: never pool it.
		if (pgsql_thread___multiplexing && (DSS == STATE_MARIADB_GENERIC || DSS == STATE_READY) &&
			sess && sess->session_fast_forward == SESSION_FORWARD_TYPE_NONE &&
			myconn->healthy == true && myconn->reusable == true &&
			myconn->IsActiveTransaction() == false && myconn->MultiplexDisabled() == false && myconn->async_state_machine == ASYNC_IDLE &&
			myconn->is_pipeline_active() == false) {
			myconn->last_time_used = sess->thread->curtime;
			return_MySQL_Connection_To_Pool();
		} else {
			if (sess && sess->session_fast_forward == SESSION_FORWARD_TYPE_NONE) {
				// If the startup connection includes untracked session parameters (passed via options=),
				// the connection must be destroyed instead of returned to the pool. Issue #5102
				bool can_reuse_connection = sess->untracked_option_parameters.empty();
				destroy_MySQL_Connection_From_Pool(can_reuse_connection);
			} else {
				destroy_MySQL_Connection_From_Pool(false);
			}
		}
	}
}

// Upper bounds for the size of messages received from clients, see buffer2array().
static constexpr uint32_t PGSQL_MAX_PREAUTH_MESSAGE_SIZE = 65536;
static constexpr uint32_t PGSQL_MAX_MESSAGE_SIZE = 0x40000000; // PostgreSQL's 1GB message limit

int PgSQL_Data_Stream::buffer2array() {
	int ret = 0;
	unsigned char header[5];

	{
		unsigned long s = queue_data(queueIN);
		if (s == 0) return ret;
		if ((queueIN.pkt.size == 0) && s < sizeof(header)) {
			queue_zero(queueIN);
		}
	}
	if ((queueIN.pkt.size == 0) && queue_data(queueIN) >= sizeof(header)) {
		proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . Reading the header of a new packet\n", sess);
		memcpy(header, queue_r_ptr(queueIN), sizeof(header));
		queue_r(queueIN, sizeof(header));
		uint32_t pkgsize = 0;


		unsigned int read_pos = 0;
		const uint8_t type8 = header[0];
		if (type8 != 0) {
			read_pos++;
			pkgsize++;
		}

		unsigned a, b, c, d;

		a = header[read_pos++];
		b = header[read_pos++];
		c = header[read_pos++];
		d = header[read_pos++];
		pkgsize += (a << 24) | (b << 16) | (c << 8) | d;

		if (pkgsize < sizeof(header)) {
			proxy_error("Malformed packet (size=%u) received from received from client %s:%d\n", pkgsize, addr.addr ? addr.addr : "", addr.port);
			shut_soft();
			return 0;
		}

		// The length prefix is untrusted: bound it before allocating (GHSA-33xp-q4g3-r79r).
		// Before authentication only startup, SSL and authentication messages are valid;
		// PostgreSQL itself limits these to 10000 bytes (startup) and 65535 (auth tokens).
		// After it, no message may exceed PostgreSQL's 1GB message size limit.
		uint32_t max_pkgsize = UINT32_MAX;
		if (myds_type == MYDS_FRONTEND) {
			max_pkgsize = (sess == nullptr || sess->status == CONNECTING_CLIENT)
				? PGSQL_MAX_PREAUTH_MESSAGE_SIZE : PGSQL_MAX_MESSAGE_SIZE;
		}
		if (pkgsize > max_pkgsize) {
			proxy_error("Oversized packet (size=%u, max=%u) received from client %s:%d\n", pkgsize, max_pkgsize, addr.addr ? addr.addr : "", addr.port);
			shut_soft();
			return 0;
		}

		// PostgreSQL packets should always be >= 5 bytes.
		queueIN.pkt.ptr = l_alloc(pkgsize);
		if (queueIN.pkt.ptr == NULL) {
			proxy_error("Failed to allocate %u bytes for packet received from %s:%d\n", pkgsize, addr.addr ? addr.addr : "", addr.port);
			shut_soft();
			return 0;
		}
		queueIN.pkt.size = pkgsize;

		memcpy(queueIN.pkt.ptr, header, sizeof(header)); // immediately copy the header into the packet
		queueIN.partial = sizeof(header);
		ret += sizeof(header);
	}
	if ((queueIN.pkt.size > 0) && queue_data(queueIN)) {
		int b = (queue_data(queueIN) > (queueIN.pkt.size - queueIN.partial) ? (queueIN.pkt.size - queueIN.partial) : queue_data(queueIN));
		proxy_debug(PROXY_DEBUG_PKT_ARRAY, 5, "Session=%p . Copied %d bytes into packet\n", sess, b);
		memcpy((unsigned char*)queueIN.pkt.ptr + queueIN.partial, queue_r_ptr(queueIN), b);
		queue_r(queueIN, b);
		queueIN.partial += b;
		ret += b;
	}
	if ((queueIN.pkt.size > 0) && (queueIN.pkt.size == queueIN.partial)) {
		PSarrayIN->add(queueIN.pkt.ptr, queueIN.pkt.size);
		pkts_recv++;
		queueIN.pkt.size = 0;
		queueIN.pkt.ptr = NULL;
	}
	return ret;
}

#ifdef PROXYSQL31
bool PgSQL_Data_Stream::start_client_tls() {
	rbio_ssl = BIO_new(BIO_s_mem());
	wbio_ssl = BIO_new(BIO_s_mem());
	ssl = GloVars.get_SSL_new();
	if (rbio_ssl == nullptr || wbio_ssl == nullptr || ssl == nullptr) {
		// The BIOs are not attached to ssl yet, so SSL_free() would not free them.
		if (rbio_ssl) BIO_free(rbio_ssl);
		if (wbio_ssl) BIO_free(wbio_ssl);
		if (ssl) SSL_free(ssl);
		rbio_ssl = nullptr;
		wbio_ssl = nullptr;
		ssl = nullptr;
		// The SSLRequest path has set encrypted already: left set, writeout() would use the null ssl.
		encrypted = false;
		proxy_error("Cannot start TLS for client %s:%d: out of memory\n", addr.addr, addr.port);
		return false;
	}
	// Keep records within libpq's guaranteed read window. See PGSQL_TLS_MAX_SEND_FRAGMENT.
	SSL_set_max_send_fragment(ssl, PGSQL_TLS_MAX_SEND_FRAGMENT);
	DSS = STATE_SSL_INIT;
#ifdef PROXYSQL31
	tls13_handshake_complete = false;
#endif
	SSL_set_ex_data(ssl, pgsql_client_ssl_ex_index(), this);
	SSL_set_fd(ssl, fd);
	SSL_set_accept_state(ssl);
	SSL_set_bio(ssl, rbio_ssl, wbio_ssl);
	encrypted = true; // the SSLRequest path has already set it, the direct TLS path has not
	proxysql_keylog_attach_callback(GloVars.get_SSL_ctx());
	return true;
}

bool PgSQL_Data_Stream::read_proxy_protocol_header() {
	// The start of the connection must be "PROXY", or a prefix of it while fewer bytes arrived.
	if (memcmp(proxy_header_buf, "PROXY", std::min<size_t>(proxy_header_len, 5)) != 0) {
		proxy_warning("Connection from client %s:%d starts like a PROXY header but is not one. Closing connection\n",
			addr.addr ? addr.addr : "", addr.port);
		return false;
	}
	// Peek rather than read: the bytes after CRLF are the startup packet (or a TLS ClientHello),
	// which must be left in the socket for the first-packet read.
	const size_t room = PROXY_V1_MAX_HEADER_LEN - proxy_header_len;
	const ssize_t n = recv(fd, proxy_header_buf + proxy_header_len, room, MSG_PEEK);
	if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
		proxy_warning("Client %s:%d closed the connection before the end of its PROXY header\n",
			addr.addr ? addr.addr : "", addr.port);
		return false;
	}
	const size_t avail = proxy_header_len + (n > 0 ? (size_t)n : 0);
	size_t len = 0; // header length including CRLF, 0 if no CRLF was found
	for (size_t i = (proxy_header_len > 0 ? proxy_header_len - 1 : 0); i + 1 < avail; i++) {
		if (proxy_header_buf[i] == '\r' && proxy_header_buf[i + 1] == '\n') {
			len = i + 2;
			break;
		}
	}
	if (len == 0) {
		if (avail >= PROXY_V1_MAX_HEADER_LEN) {
			proxy_warning("PROXY header from client %s:%d has no CRLF within %zu bytes. Closing connection\n",
				addr.addr ? addr.addr : "", addr.port, PROXY_V1_MAX_HEADER_LEN);
			return false;
		}
		// The network split the header: everything that arrived belongs to it. Consume it, so
		// poll() does not report the same bytes again, and wait for the rest.
		if (n > 0 && recv(fd, proxy_header_buf + proxy_header_len, (size_t)n, 0) != n) {
			proxy_warning("Unable to read PROXY header from client %s:%d. Closing connection\n",
				addr.addr ? addr.addr : "", addr.port);
			return false;
		}
		if (n > 0) {
			bytes_info.bytes_recv += n;
			proxy_header_len += (size_t)n;
		}
		if (memcmp(proxy_header_buf, "PROXY", std::min<size_t>(proxy_header_len, 5)) != 0) {
			proxy_warning("Connection from client %s:%d starts like a PROXY header but is not one. Closing connection\n",
				addr.addr ? addr.addr : "", addr.port);
			return false;
		}
		return true;
	}
	const size_t rest = len - proxy_header_len;
	if (recv(fd, proxy_header_buf + proxy_header_len, rest, 0) != (ssize_t)rest) {
		proxy_warning("Unable to read PROXY header from client %s:%d. Closing connection\n",
			addr.addr ? addr.addr : "", addr.port);
		return false;
	}
	bytes_info.bytes_recv += rest;
	proxy_header_buf[len] = '\0';
	proxy_header_len = 0;
	proxy_header_checked = true;
	if (len < 5 || memcmp(proxy_header_buf, "PROXY", 5) != 0) {
		proxy_warning("Connection from client %s:%d starts like a PROXY header but is not one. Closing connection\n",
			addr.addr ? addr.addr : "", addr.port);
		return false;
	}
	return apply_proxy_protocol_header(proxy_header_buf, len);
}

bool PgSQL_Data_Stream::apply_proxy_protocol_header(const char* header, size_t len) {
	// Same rules as the MySQL listener (MySQL_Data_Stream::buffer2array()): '*' trusts every peer,
	// otherwise the real TCP peer must be in one of the listed subnets.
	const char* networks = pgsql_thread___proxy_protocol_networks ? pgsql_thread___proxy_protocol_networks : "";
	ProxyProtocolInfo ppi;
	bool accept_proxy = false;
	if (strcmp(networks, "*") == 0) {
		accept_proxy = true;
	} else if (networks[0] != '\0' && client_addr && ppi.is_client_in_any_subnet(client_addr, networks)) {
		accept_proxy = true;
	}
	if (accept_proxy == false) {
		proxy_warning("Skipping PROXY header from IP %s because not matching pgsql-proxy_protocol_networks\n",
			addr.addr ? addr.addr : "");
		return true;
	}
	if (ppi.parseProxyProtocolHeader(header, len)) {
		delete PROXY_info;
		PROXY_info = new ProxyProtocolInfo(ppi);
		// Keep the load balancer's address, then report the original client everywhere addr is used
		// (processlist, query rules client_addr, events and audit logs).
		if (addr.addr) {
			snprintf(PROXY_info->proxy_address, sizeof(PROXY_info->proxy_address), "%s", addr.addr);
			free(addr.addr);
		}
		PROXY_info->proxy_port = addr.port;
		addr.addr = strdup(PROXY_info->source_address);
		addr.port = PROXY_info->source_port;
	} else if (ppi.header_was_unknown) {
		// GHSA-gw94-85m2-x8v2: the addresses after PROXY UNKNOWN must be ignored; the real TCP peer
		// stays the client address. The header is still recorded, for the session's JSON.
		delete PROXY_info;
		PROXY_info = new ProxyProtocolInfo(ppi);
		if (addr.addr) {
			snprintf(PROXY_info->proxy_address, sizeof(PROXY_info->proxy_address), "%s", addr.addr);
			proxy_info("Ignoring PROXY UNKNOWN header from IP %s; using real TCP peer as client address\n", addr.addr);
		}
		PROXY_info->proxy_port = addr.port;
	} else {
		// A trusted peer sent a line that is not a valid PROXY header: the client it speaks for
		// is unknown. The connection is closed, as the PROXY protocol requires and as the MySQL
		// listener does, instead of going on as if the load balancer were the client.
		proxy_warning("Malformed PROXY header from IP %s . Closing connection\n", addr.addr ? addr.addr : "");
		return false;
	}
	return true;
}

int pgsql_client_ssl_ex_index() {
	static const int idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
	return idx;
}

int pgsql_alpn_select_cb(SSL* ssl, const unsigned char** out, unsigned char* outlen,
	const unsigned char* in, unsigned int inlen, void*) {
	if (SSL_get_ex_data(ssl, pgsql_client_ssl_ex_index()) == nullptr) return SSL_TLSEXT_ERR_NOACK;
	static const unsigned char pg_alpn[] = { 10, 'p','o','s','t','g','r','e','s','q','l' };
	if (SSL_select_next_proto(const_cast<unsigned char**>(out), outlen, pg_alpn, sizeof(pg_alpn), in, inlen)
		!= OPENSSL_NPN_NEGOTIATED) {
		return SSL_TLSEXT_ERR_ALERT_FATAL;
	}
	return SSL_TLSEXT_ERR_OK;
}

void pgsql_install_alpn(SSL_CTX* ctx) {
	if (ctx) SSL_CTX_set_alpn_select_cb(ctx, pgsql_alpn_select_cb, nullptr);
}
#endif // PROXYSQL31
