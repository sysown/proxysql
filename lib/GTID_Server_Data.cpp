#include "GTID_Server_Data.h"
#include "MySQL_HostGroups_Manager.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstring>
#include "ev.h"
#include <iterator>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>


extern ProxySQL_Admin *GloAdmin;

extern MySQL_Threads_Handler *GloMTH;

extern MySQL_Monitor *GloMyMon;

static pthread_mutex_t ev_loop_mutex = PTHREAD_MUTEX_INITIALIZER;

static void gtid_async_cb(struct ev_loop *loop, struct ev_async *watcher, int revents) {
	if (glovars.shutdown) {
		ev_break(loop);
	}
	pthread_mutex_lock(&ev_loop_mutex);
	MyHGM->gtid_missing_nodes = false;
	MyHGM->generate_mysql_gtid_executed_tables();
	pthread_mutex_unlock(&ev_loop_mutex);
	return;
}

static void gtid_timer_cb (struct ev_loop *loop, struct ev_timer *timer, int revents) {
	if (GloMTH == nullptr) { return; }
	ev_timer_stop(loop, timer);
	ev_timer_set(timer, __sync_add_and_fetch(&GloMTH->variables.binlog_reader_connect_retry_msec,0)/1000, 0);
	if (glovars.shutdown) {
		ev_break(loop);
	}
	if (MyHGM->gtid_missing_nodes) {
		pthread_mutex_lock(&ev_loop_mutex);
		MyHGM->gtid_missing_nodes = false;
		MyHGM->generate_mysql_gtid_executed_tables();
		pthread_mutex_unlock(&ev_loop_mutex);
	}
	ev_timer_start(loop, timer);
	return;
}

/**
 * @brief Data reception callback for established GTID server connections
 *
 * This callback handles reading GTID data from established connections to binlog readers.
 * It processes incoming GTID information and manages connection failures gracefully.
 *
 * On successful read:
 * - Processes the received GTID data
 * - Calls dump() to parse and update GTID sets
 *
 * On read failure:
 * - Marks the server connection as inactive
 * - Sets gtid_missing_nodes flag to trigger reconnection
 * - Performs proper cleanup of socket and watcher resources
 * - Clears the watcher reference to maintain clean state
 *
 * @param loop The event loop (unused in this implementation)
 * @param w The I/O watcher for data reception
 * @param revents The events that triggered this callback
 *
 * @note This function is critical for maintaining GTID synchronization stability
 * @note Proper resource cleanup prevents memory leaks and maintains system stability
 */
void reader_cb(struct ev_loop *loop, struct ev_io *w, int revents) {
	pthread_mutex_lock(&ev_loop_mutex);
	if (revents & EV_READ) {
		GTID_Server_Data *sd = (GTID_Server_Data *)w->data;
		bool rc = true;
		rc = sd->readall();
		if (rc == false) {
			MyHGM->gtid_missing_nodes = true;
			sd->active = false;
			proxy_warning("GTID: failed to read from ProxySQL binlog reader on port %d for server %s:%d\n", sd->port, sd->address, sd->mysql_port);

			ev_io_stop(MyHGM->gtid_ev_loop, w);
			close(w->fd);
			free(w);
			sd->w = nullptr;
		} else {
			sd->dump();
			if (sd->active == false) {
				// protocol error detected during parsing (e.g. unsupported message type)
				MyHGM->gtid_missing_nodes = true;
				proxy_warning("GTID: protocol error from ProxySQL binlog reader on port %d for server %s:%d , disconnecting\n", sd->port, sd->address, sd->mysql_port);
				ev_io_stop(MyHGM->gtid_ev_loop, w);
				close(w->fd);
				free(w);
				sd->w = nullptr;
			}
		}
	}
	pthread_mutex_unlock(&ev_loop_mutex);
}

/**
 * @brief Connection establishment callback for GTID server connections
 *
 * This callback is triggered when a non-blocking connect() operation completes.
 * It handles both successful connections and connection failures with proper
 * resource cleanup and state management.
 *
 * On successful connection:
 * - Stops and frees the connect watcher
 * - Creates a new read watcher for data reception
 * - Starts the read watcher to begin GTID data processing
 *
 * On connection failure:
 * - Marks server as inactive
 * - Logs appropriate warning messages
 * - Performs proper cleanup of socket and watcher resources
 *
 * @param loop The event loop (unused in this implementation)
 * @param w The I/O watcher for the connection
 * @param revents The events that triggered this callback
 *
 * @note This function ensures proper resource management to prevent memory leaks
 * @note Takes ev_loop_mutex to ensure thread-safe operations
 */
void connect_cb(EV_P_ ev_io *w, int revents) {
	pthread_mutex_lock(&ev_loop_mutex);
	if (revents & EV_WRITE) {
		int fd = w->fd;
		GTID_Server_Data *sd = (GTID_Server_Data *)w->data;

		// connect() completed, this watcher is no longer needed
		ev_io_stop(MyHGM->gtid_ev_loop, w);
		free(w);
		sd->w = nullptr;

		// Based on fd status, proceed to next step -> waiting for read event on the socket
		int error = 0;
		socklen_t optlen = sizeof(error);
		int rc = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &optlen);
		if (rc == -1 || error != 0) {
			/* connection failed */
			MyHGM->gtid_missing_nodes = true;
			sd->active = false;
			proxy_warning("GTID: failed to connect to ProxySQL binlog reader on port %d for server %s:%d\n", sd->port, sd->address, sd->mysql_port);
			close(fd);
		} else {
			// A new connection may reach a different reader, even one serving the
			// other GTID flavor: start from its bootstrap, not from what the
			// previous connection established (issue #6334).
			sd->reset_reader_stream();
			struct ev_io *read_watcher = (struct ev_io *) malloc(sizeof(struct ev_io));
			read_watcher->data = sd;
			sd->w = read_watcher;
			ev_io_init(read_watcher, reader_cb, fd, EV_READ);
			ev_io_start(MyHGM->gtid_ev_loop, read_watcher);
		}
	}
	pthread_mutex_unlock(&ev_loop_mutex);
}

struct ev_io * new_connect_watcher(char *address, uint16_t gtid_port, uint16_t mysql_port) {
	int s;

	if ((s = socket(AF_INET, SOCK_STREAM, 0)) == -1) {
		perror("socket");
		return NULL;
	}

	ioctl_FIONBIO(s,1);

	// The reader is silent while the server is idle, so a dead stream (partition,
	// reader restarted behind the same address) looks idle and the GTID set freezes.
	// Keepalive turns it into a read error within ~30 s; reader_cb() then reconnects.
	{
		int on = 1;
		setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
#if defined(TCP_KEEPIDLE) || defined(TCP_KEEPALIVE)
		int idle = 10;
# ifdef TCP_KEEPIDLE
		setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
# else // macOS
		setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &idle, sizeof(idle));
# endif
#endif
#ifdef TCP_KEEPINTVL
		int intvl = 5;
		setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
#endif
#ifdef TCP_KEEPCNT
		int cnt = 3;
		setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
#ifdef TCP_USER_TIMEOUT
		unsigned int user_timeout_ms = 30000;
		setsockopt(s, IPPROTO_TCP, TCP_USER_TIMEOUT, &user_timeout_ms, sizeof(user_timeout_ms));
#endif
	}

	struct addrinfo hints;
	struct addrinfo *res = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_protocol= IPPROTO_TCP;
	hints.ai_family= AF_UNSPEC;
	hints.ai_socktype= SOCK_STREAM;

	char str_port[NI_MAXSERV+1];
	snprintf(str_port, sizeof(str_port), "%d", gtid_port);

	int gai_rc = getaddrinfo(address, str_port, &hints, &res);
	if (gai_rc || res == NULL) {
		if (res != NULL) {
			freeaddrinfo(res);
		}
		close(s);
		//exit here
		return NULL;
	}

	int status = connect(s, res->ai_addr, res->ai_addrlen);

	// Free linked list
	freeaddrinfo(res);

	if ((status == 0) || ((status == -1) && (errno == EINPROGRESS))) {
		struct ev_io *c = (struct ev_io *)malloc(sizeof(struct ev_io));
		if (c) {
			ev_io_init(c, connect_cb, s, EV_WRITE);
			return c;
		}
		/* else error */
	}
	close(s);
	return NULL;
}

GTID_Server_Data::GTID_Server_Data(struct ev_io *_w, char *_address, uint16_t _port, uint16_t _mysql_port) {
	active = true;
	gtid_flavor = GTID_ID_FLAVOR_UNKNOWN;
	w = _w;
	size = 1024; // 1KB buffer
	data = (char *)malloc(size);
	memset(uuid_server, 0, sizeof(uuid_server));
	pos = 0;
	len = 0;
	address = strdup(_address);
	port = _port;
	mysql_port = _mysql_port;
	events_read = 0;
	pthread_rwlock_init(&executed_rwlock, nullptr);
}

void GTID_Server_Data::resize(size_t _s) {
	char *data_ = (char *)malloc(_s);
	memcpy(data_, data, (_s > size ? size : _s));
	size = _s;
	free(data);
	data = data_;
}

GTID_Server_Data::~GTID_Server_Data() {
	pthread_rwlock_destroy(&executed_rwlock);
	free(address);
	free(data);
}

/**
 * @brief Reads data from the GTID server connection socket
 *
 * Reads available data from the socket connection to the binlog reader.
 * Handles different read conditions to provide robust connection management:
 * - Successful read: Data is appended to internal buffer
 * - EOF (rc == 0): Connection was gracefully closed by peer
 * - Error conditions: Distinguishes between transient (EINTR/EAGAIN) and fatal errors
 *
 * This function is critical for maintaining stable GTID synchronization and
 * properly detecting connection failures for reconnection handling.
 *
 * @return bool True if read was successful or should be retried, false on fatal errors
 *
 * @note Expands buffer automatically when full to prevent data loss
 * @note EINTR and EAGAIN are not treated as errors for non-blocking sockets
 */
bool GTID_Server_Data::readall() {
	if (size == len) {
		// buffer is full, expand
		resize(len * 2);
	}

	int rc = 0;
	rc = read(w->fd, data+len, size-len);
	if (rc > 0) {
		len += rc;
		return true;
	}

	int myerr = errno;
	if (rc == 0) {
		proxy_info("Read returned EOF\n");
		return false;
	}

	// rc == -1
	proxy_error("Read failed, error %d\n", myerr);
	if(myerr == EINTR || myerr == EAGAIN) {
		// non-blocking fd, so this should not be considered as an error
		return true;
	} else {
		return false;
	}
}


void GTID_Server_Data::reset_reader_stream() {
	pthread_rwlock_wrlock(&executed_rwlock);
	gtid_flavor = GTID_ID_FLAVOR_UNKNOWN;
	memset(uuid_server, 0, sizeof(uuid_server));
	pos = 0;
	len = 0;
	// The new connection is not known to reach the same server (failover,
	// address reassigned, server restored from a backup): keeping the old set
	// could route a causal read to a server that lacks the GTID. Until the
	// bootstrap re-sends the set, GTID-routed reads skip this server.
	gtid_executed.clear();
	pthread_rwlock_unlock(&executed_rwlock);
}

bool GTID_Server_Data::gtid_exists(char *gtid_uuid, uint64_t gtid_trxid) {
	pthread_rwlock_rdlock(&executed_rwlock);
	bool found = gtid_executed.has_gtid((std::string)gtid_uuid, gtid_trxid);
	pthread_rwlock_unlock(&executed_rwlock);
	return found;
}

bool GTID_Server_Data::add_gtid_from_ok(const char* gtid) {
	if (gtid == nullptr) {
		return false;
	}

	// A single GTID covers the common case: MariaDB's 'last_gtid' (d-s-n) and
	// MySQL's tracked OWN_GTID value when exactly one transaction was committed.
	ParsedGTID parsed;
	if (!parse_gtid(gtid, &parsed)) {
		// A session that committed several transactions delivers a GTID SET
		// ('uuid:582-584', 'uuid:636:638'): record every interval instead of
		// rejecting it, otherwise the server advertises less than the session
		// actually wrote and causal reads wait forever (issue #6415,
		// pre-existing at v3.0.11 but closed here while the grammar is being
		// taught to the routing paths).
		std::map<std::string, std::vector<TrxId_Interval>> intervals;
		if (!parse_gtid_set(gtid, strlen(gtid), &intervals)) {
			return false;
		}
		bool updated = false;
		pthread_rwlock_wrlock(&executed_rwlock);
		for (const auto& entry : intervals) {
			for (const auto& iv : entry.second) {
				updated |= gtid_executed.add(entry.first, iv);
			}
		}
		pthread_rwlock_unlock(&executed_rwlock);
		return updated;
	}

	pthread_rwlock_wrlock(&executed_rwlock);
	bool updated;
	if (parsed.mariadb) {
		updated = gtid_executed.add(parsed.id, trxid_t(1), parsed.trxid);
		gtid_executed.set_server_id(parsed.id, parsed.server_id);
	} else {
		updated = gtid_executed.add(parsed.id, parsed.trxid);
	}
	pthread_rwlock_unlock(&executed_rwlock);
	return updated;
}

std::string GTID_Server_Data::gtid_executed_to_string() {
	return get_gtid_executed_snapshot().gtid_executed;
}

GTID_Executed_Snapshot GTID_Server_Data::get_gtid_executed_snapshot() {
	pthread_rwlock_rdlock(&executed_rwlock);
	GTID_Executed_Snapshot snapshot { gtid_executed.to_display_string(), events_read };
	pthread_rwlock_unlock(&executed_rwlock);
	return snapshot;
}

void GTID_Server_Data::read_all_gtids() {
		while (read_next_gtid()) {
		}
	}

void GTID_Server_Data::dump() {
	if (len==0) {
		return;
	}
	read_all_gtids();
	if (pos >= len/2) {
		memmove(data,data+pos,len-pos);
		len = len-pos;
		pos = 0;
	}
}

bool GTID_Server_Data::writeout() {
	bool ret = true;
	if (len==0) {
		return ret;
	}
	int rc = 0;
	rc = write(w->fd,data+pos,len-pos);
	if (rc > 0) {
		pos += rc;
		if (pos >= len/2) {
			memmove(data,data+pos,len-pos);
			len = len-pos;
			pos = 0;
		}
	}
	return ret;
}

/*
 * The wire format for the binlogreader is five distinct messages, in plaintext:
 *
 * ST=<uuid>:<trxid>[-<trxid>][:<trxid>[-<trxid>]...][,<uuid>:...] : Bootstrap message, providing individual transaction ID or trxid ranges for all seen UUID servers.
 *                                                              A UUID with gaps has several intervals, as in @@gtid_executed.
 * I1=<uuid>:<trxid>                                            : Latest seen single trxid for a given UUID.
 * I2=<trxid>                                                   : Latest seen single trxid, reusing UUID from previous I1/I3 message.
 * I3=<uuid>:<trxid_start>-<trxid_end>                         : Latest seen trxid range for a given UUID.
 * I4=<trxid_start>-<trxid_end>                                : Latest seen trxid range, reusing UUID from previous I1/I3 message.
 *
 * The id field is either a MySQL UUID (32 hexadecimal digits, dashes optional)
 * or a MariaDB domain id (decimal). An endpoint uses one flavor only: the
 * first id-bearing message fixes it and every later id must match, otherwise
 * the message is invalid and the reader is disconnected.
 */

// Classifies an id field. Returns GTID_ID_FLAVOR_UNKNOWN for anything that is
// neither a 32 hex digit MySQL UUID nor a canonical decimal MariaDB domain id.
//
// A 32 character dash-free id is a UUID even when every one of its characters
// is a decimal digit: a MariaDB domain id is a canonical uint32, so it spans
// 0..UINT32_MAX and any longer decimal spelling is out of range. The shape must
// be tested before the decimal spelling, because the reader sends a UUID dashed
// in ST= and stripped in I1/I3, and taking the stripped all-decimal form for a
// domain would make the same endpoint a UUID at ST= and a domain at I1=.
static int detect_id_flavor(const char *id, size_t len) {
	if (id == nullptr || len == 0) {
		return GTID_ID_FLAVOR_UNKNOWN;
	}

	bool only_digits = true;
	size_t hex_digits = 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = static_cast<unsigned char>(id[i]);
		if (c >= '0' && c <= '9') {
			hex_digits++;
			continue;
		}
		only_digits = false;
		if (c == '-') {
			continue;
		}
		if (!gtid_is_hex_digit(c)) {
			return GTID_ID_FLAVOR_UNKNOWN;
		}
		hex_digits++;
	}

	if (hex_digits == 32) {
		return GTID_ID_FLAVOR_UUID;
	}
	if (only_digits && is_canonical_mariadb_domain_id(id, len)) {
		return GTID_ID_FLAVOR_DOMAIN;
	}
	return GTID_ID_FLAVOR_UNKNOWN;
}

// Copies a reader id field into `uuid_server`: a canonical MariaDB domain id is
// kept verbatim, while the dashes of a MySQL UUID are stripped. Returns the
// number of bytes written, or -1 when the field does not fit.
static long copy_gtid_reader_id(const char *subtoken, size_t subtoken_len, char *uuid_server,
                                size_t uuid_server_size) {
	if (subtoken_len == 0) {
		uuid_server[0] = '\0';
		return 0;
	}

	size_t written = 0;
	const bool all_digits = std::all_of(subtoken, subtoken + subtoken_len, [](unsigned char c) {
		return c >= '0' && c <= '9';
	});
	if (all_digits) {
		if (subtoken_len + 1 >= uuid_server_size) {
			return -1;
		}
		memcpy(uuid_server, subtoken, subtoken_len);
		written = subtoken_len;
	} else {
		for (size_t i = 0; i < subtoken_len; i++) {
			if (subtoken[i] == '-') {
				continue;
			}
			if (written + 1 >= uuid_server_size) {
				return -1;
			}
			uuid_server[written++] = subtoken[i];
		}
	}
	uuid_server[written] = '\0';
	return static_cast<long>(written);
}

// Records the flavor of an id field, rejecting unknown ids and any change of
// flavor on an endpoint that already established one.
static bool accept_id_flavor(int &current, int candidate) {
	if (candidate == GTID_ID_FLAVOR_UNKNOWN) {
		return false;
	}
	if (current == GTID_ID_FLAVOR_UNKNOWN) {
		current = candidate;
		return true;
	}
	return current == candidate;
}

/**
 * @brief Merges a validated bootstrap into the executed set in bulk.
 * @return true if @p dst changed.
 */
static bool add_all(GTID_Set& dst, GTID_Set& src) {
	bool updated = false;
	for (auto& entry : src.map) {
		auto& current = dst.map[entry.first];
		// The executed intervals are already sorted. Sort the incoming list once,
		// then merge the two lists and coalesce overlapping or adjacent ranges.
		entry.second.sort();
		auto merged = current;
		merged.merge(entry.second);
		for (auto it = merged.begin(); it != merged.end();) {
			auto next = std::next(it);
			if (next == merged.end()) break;
			if (next->start <= it->end ||
				(it->end < LLONG_MAX && next->start == it->end + 1)) {
				it->end = std::max(it->end, next->end);
				merged.erase(next);
			} else {
				++it;
			}
		}
		if (merged != current) {
			current.swap(merged);
			updated = true;
		}
	}
	return updated;
}

bool GTID_Server_Data::read_next_gtid() {
	pthread_rwlock_wrlock(&executed_rwlock);
	if (len==0) {
		pthread_rwlock_unlock(&executed_rwlock);
		return false;
	}
	void *nlp = NULL;
	nlp = memchr(data+pos,'\n',len-pos);
	if (nlp == NULL) {
		pthread_rwlock_unlock(&executed_rwlock);
		return false;
	}
	int l = (char *)nlp - (data+pos);
	char rec_msg[80];
	if (strncmp(data+pos,(char *)"ST=",3)==0) {
		// we are reading the bootstrap
		bool invalid_msg = false;
		char *bs = (char *)malloc(l+1-3); // length + 1 (null byte) - 3 (header)
		memcpy(bs, data+pos+3, l-3);
		bs[l-3] = '\0';
		char *saveptr1=NULL;
		char *token = NULL;
		char *str1 = NULL;
		bool updated = false;
		// Merged into gtid_executed only if the whole line is valid (#6723).
		GTID_Set bootstrap_set;

		// One entry: the id (UUID or MariaDB domain), then one or more of its
		// intervals, as in @@gtid_executed: 'uuid:1-3:7:10-12' (#6723).
		auto parse_entry = [this, &bootstrap_set](char *entry) -> bool {
			// strtok_r() skips empty fields: reject 'id::1', ':1' and 'id:1:' first.
			const size_t entry_len = strlen(entry); // NOSONAR(cpp:S5813): a strtok_r() token inside the NUL-terminated `bs` copy of the record.
			if (entry[0] == ':' || entry[entry_len - 1] == ':' || strstr(entry, "::") != NULL) {
				return false;
			}
			char *saveptr = NULL;
			char *id = strtok_r(entry, ":", &saveptr);
			const size_t id_len = strlen(id); // NOSONAR(cpp:S5813): strtok_r() returns a NUL-terminated token inside the NUL-terminated `bs` copy of the record.
			if (!accept_id_flavor(gtid_flavor, detect_id_flavor(id, id_len))) {
				return false; // unknown id, or a flavor change within one bootstrap line
			}
			if (copy_gtid_reader_id(id, id_len, uuid_server, sizeof(uuid_server)) < 0) {
				return false;
			}
			int intervals = 0;
			for (char *s = strtok_r(NULL, ":", &saveptr); s != NULL; s = strtok_r(NULL, ":", &saveptr)) {
				TrxId_Interval iv(trxid_t(0));
				if (!TrxId_Interval::parse(s, &iv)) {
					return false;
				}
				bootstrap_set.map[uuid_server].push_back(iv);
				intervals++;
			}
			return intervals > 0; // an id needs at least one interval
		};

		// An empty set is valid, but strtok_r would silently discard empty entries.
		if (l > 3 && (bs[0] == ',' || bs[l - 4] == ',' || strstr(bs, ",,") != nullptr)) {
			invalid_msg = true;
		}
		for (str1 = bs; !invalid_msg; str1 = NULL) {
			token = strtok_r(str1, ",", &saveptr1);
			if (token == NULL) {
				break;
			}
			if (!parse_entry(token)) {
				invalid_msg = true;
				break;
			}
		}
		pos += l+1;
		free(bs);

		if (!invalid_msg) {
			updated = add_all(gtid_executed, bootstrap_set);
		}

		if (invalid_msg) {
			proxy_warning("GTID: invalid bootstrap message from binlog reader on port %d for server %s:%d, disconnecting\n",
				port, address, mysql_port);
			active = false;
			pthread_rwlock_unlock(&executed_rwlock);
			return false;
		}

		if (updated) {
			events_read++;
		}
	} else {
		if (l >= (int)sizeof(rec_msg)) {
			pos += l + 1;
			proxy_warning("GTID: oversized message from binlog reader on port %d for server %s:%d, disconnecting\n",
				port, address, mysql_port);
			active = false;
			pthread_rwlock_unlock(&executed_rwlock);
			return false;
		}
		size_t rec_msg_len = (size_t)l;
		memcpy(rec_msg, data + pos, rec_msg_len);
		pos += l+1;
		rec_msg[rec_msg_len] = 0;
		if (rec_msg[0] != 'I') {
			pthread_rwlock_unlock(&executed_rwlock);
			return true;
		}
		bool invalid_msg = false;
		auto copy_uuid = [this, &rec_msg](char *delimiter) {
			const int uuid_len = delimiter - (rec_msg + 3);
			if (uuid_len < 0 || (size_t)uuid_len >= sizeof(uuid_server)) {
				return false;
			}
			memcpy(uuid_server, rec_msg + 3, (size_t)uuid_len);
			uuid_server[uuid_len] = 0;
			return true;
		};
		char *a = NULL;
		switch (rec_msg[1]) {
		case '1': // single trxid with UUID
			a = strchr(rec_msg+3,':');
			if (a == NULL || !accept_id_flavor(gtid_flavor,
			                                 detect_id_flavor(rec_msg+3, (size_t)(a - (rec_msg+3))))
					|| !copy_uuid(a)) {
				invalid_msg = true;
				break;
			}
			gtid_executed.add((std::string)uuid_server, (trxid_t)atoll(a+1));
			events_read++;
			break;
		case '2': // single trxid, reuse last UUID
			if (gtid_flavor == GTID_ID_FLAVOR_UNKNOWN) {
				// no id-bearing message was seen yet, nothing to reuse
				invalid_msg = true;
				break;
			}
			gtid_executed.add((std::string)uuid_server, (trxid_t)atoll(rec_msg+3));
			events_read++;
			break;
		case '3': { // trxid range with UUID
			a = strchr(rec_msg+3,':');
			if (a == NULL || !accept_id_flavor(gtid_flavor,
			                                 detect_id_flavor(rec_msg+3, (size_t)(a - (rec_msg+3))))
					|| !copy_uuid(a)) {
				invalid_msg = true;
				break;
			}
			TrxId_Interval iv(trxid_t(0));
			if (!TrxId_Interval::parse(a+1, &iv)) {
				invalid_msg = true;
				break;
			}
			gtid_executed.add((std::string)uuid_server, iv);
			events_read++;
			break;
		}
		case '4': { // trxid range, reuse last UUID
			if (gtid_flavor == GTID_ID_FLAVOR_UNKNOWN) {
				invalid_msg = true;
				break;
			}
			TrxId_Interval iv(trxid_t(0));
			if (!TrxId_Interval::parse(rec_msg+3, &iv)) {
				invalid_msg = true;
				break;
			}
			gtid_executed.add((std::string)uuid_server, iv);
			events_read++;
			break;
		}
		default:
			invalid_msg = true;
		}

		if (invalid_msg) {
			proxy_warning("GTID: invalid or unsupported message (%s) from binlog reader on port %d for server %s:%d, disconnecting\n",
				rec_msg, port, address, mysql_port);
			active = false;
			pthread_rwlock_unlock(&executed_rwlock);
			return false;
		}
	}
	pthread_rwlock_unlock(&executed_rwlock);
	return true;
}

void * GTID_syncer_run() {
	//struct ev_loop * gtid_ev_loop;
	//gtid_ev_loop = NULL;
	set_thread_name("GTID", GloVars.set_thread_name);
	MyHGM->gtid_ev_loop = ev_loop_new (EVBACKEND_POLL | EVFLAG_NOENV);
	if (MyHGM->gtid_ev_loop == NULL) {
		proxy_error("could not initialise GTID sync loop\n");
		exit(EXIT_FAILURE);
	}
	//ev_async_init(gtid_ev_async, gtid_async_cb);
	//ev_async_start(gtid_ev_loop, gtid_ev_async);
	MyHGM->gtid_ev_timer = (struct ev_timer *)malloc(sizeof(struct ev_timer));
	ev_async_init(MyHGM->gtid_ev_async, gtid_async_cb);
	ev_async_start(MyHGM->gtid_ev_loop, MyHGM->gtid_ev_async);
	//ev_timer_init(MyHGM->gtid_ev_timer, gtid_timer_cb, __sync_add_and_fetch(&GloMTH->variables.binlog_reader_connect_retry_msec,0)/1000, 0);
	ev_timer_init(MyHGM->gtid_ev_timer, gtid_timer_cb, 3, 0);
	ev_timer_start(MyHGM->gtid_ev_loop, MyHGM->gtid_ev_timer);
	//ev_ref(gtid_ev_loop);
	ev_run(MyHGM->gtid_ev_loop, 0);
	//sleep(1000);
	return NULL;
}
