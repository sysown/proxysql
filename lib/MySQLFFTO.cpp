#include "proxysql.h"
#ifdef PROXYSQL31
#include "Query_Processor_ParserSQL.h"
#endif
#include "MySQL_HostGroups_Manager.h"
#include "MySQL_Thread.h"
#include "MySQL_Session.h"
#include "MySQL_Data_Stream.h"
#include "MySQL_Query_Processor.h"
#include "MySQL_Protocol.h"
#include "MySQL_Variables.h"
#include "MySQLFFTO.hpp"
#include "MySQLProtocolUtils.h"
#include "MySQL_Query_Attributes.h"
#ifndef SPOOKYV2
#include "SpookyV2.h"
#define SPOOKYV2
#endif
#include "c_tokenizer.h"
#include <iostream>
#include <cstring>
#include <algorithm>
#include <string_view>

extern class MySQL_Query_Processor* GloMyQPro;
extern MySQL_HostGroups_Manager* MyHGM;

MySQLFFTO::MySQLFFTO(MySQL_Session* session)
    : m_session(session), m_state(IDLE), m_query_start_time(0), m_affected_rows(0), m_rows_sent(0) {
    m_client_buffer.reserve(1024);
    m_server_buffer.reserve(4096);
}

MySQLFFTO::~MySQLFFTO() {
    on_close();
}

void MySQLFFTO::on_client_data(const char* buf, std::size_t len) {
    if (!buf || len == 0) return;
    m_client_buffer.insert(m_client_buffer.end(), buf, buf + len);
#ifdef PROXYSQL31
	constexpr uint32_t full_payload = 0xffffff;
#endif
	const auto buffer_limit = static_cast<size_t>(mysql_thread___ffto_max_buffer_size);
	while (m_client_buffer.size() - m_client_offset >= sizeof(mysql_hdr)) {
		const mysql_hdr* hdr = reinterpret_cast<const mysql_hdr*>(m_client_buffer.data() + m_client_offset);
		uint32_t pkt_len = hdr->pkt_length;
		if (pkt_len > buffer_limit
#ifdef PROXYSQL31
			|| m_client_command.size() > buffer_limit - pkt_len
#endif
		) {
			if (m_session) m_session->ffto_bypassed = true;
			on_close();
			return;
		}
		if (m_client_buffer.size() - m_client_offset < sizeof(mysql_hdr) + pkt_len) break;
		const unsigned char* payload = reinterpret_cast<const unsigned char*>(m_client_buffer.data()) + m_client_offset + sizeof(mysql_hdr);
#ifdef PROXYSQL31
		if (!m_client_command.empty() ||
			(pkt_len == full_payload && hdr->pkt_id == 0 && payload[0] == _MYSQL_COM_QUERY && client_query_attributes())) {
			// The parameter block can extend into a later frame. Wait for the short
			// final frame (which can be empty) before interpreting the command.
			m_client_command.insert(m_client_command.end(), payload, payload + pkt_len);
			if (pkt_len < full_payload) {
				process_client_packet(m_client_command.data(), m_client_command.size());
				std::vector<unsigned char>().swap(m_client_command);
			}
		} else
#endif
			process_client_packet(payload, pkt_len);
		m_client_offset += sizeof(mysql_hdr) + pkt_len;
    }
    if (m_client_offset > 0) {
        if (m_client_offset >= m_client_buffer.size()) {
            m_client_buffer.clear();
            m_client_offset = 0;
        } else if (m_client_offset > 1024) { // Compact if offset is significant
            m_client_buffer.erase(m_client_buffer.begin(), m_client_buffer.begin() + m_client_offset);
            m_client_offset = 0;
        }
    }
}

void MySQLFFTO::on_server_data(const char* buf, std::size_t len) {
    if (!buf || len == 0) return;
    m_server_buffer.insert(m_server_buffer.end(), buf, buf + len);
    while (m_server_buffer.size() - m_server_offset >= sizeof(mysql_hdr)) {
        const mysql_hdr* hdr = reinterpret_cast<const mysql_hdr*>(m_server_buffer.data() + m_server_offset);
        uint32_t pkt_len = hdr->pkt_length;
        if (pkt_len > (uint32_t)mysql_thread___ffto_max_buffer_size) {
            if (m_session) m_session->ffto_bypassed = true;
            on_close();
            return;
        }
        if (m_server_buffer.size() - m_server_offset < sizeof(mysql_hdr) + pkt_len) break;
        const unsigned char* payload = reinterpret_cast<const unsigned char*>(m_server_buffer.data()) + m_server_offset + sizeof(mysql_hdr);
        process_server_packet(payload, pkt_len);
        m_server_offset += sizeof(mysql_hdr) + pkt_len;
    }
    if (m_server_offset > 0) {
        if (m_server_offset >= m_server_buffer.size()) {
            m_server_buffer.clear();
            m_server_offset = 0;
        } else if (m_server_offset > 1024) { // Compact if offset is significant
            m_server_buffer.erase(m_server_buffer.begin(), m_server_buffer.begin() + m_server_offset);
            m_server_offset = 0;
        }
    }
}

void MySQLFFTO::on_close() {
    if (is_in_flight_query_state() && m_query_start_time != 0) {
        unsigned long long duration = monotonic_time() - m_query_start_time;
        report_query_stats(m_current_query, duration, m_affected_rows, m_rows_sent + m_framer_rs_rows);
    }
    m_state = IDLE;
    clear_active_query();
    m_pending_prepare_query.clear();
#ifdef PROXYSQL31
    std::vector<unsigned char>().swap(m_client_command);
#endif
}

bool MySQLFFTO::is_in_flight_query_state() const {
    return m_state == AWAITING_RESPONSE || m_rs.active();
}

void MySQLFFTO::clear_active_query() {
    m_current_query.clear();
    m_query_start_time = 0;
    m_affected_rows = 0;
    m_rows_sent = 0;
    m_framer_rs_rows = 0;
    m_rs.reset();
}

bool MySQLFFTO::client_deprecate_eof() const {
    if (m_session && m_session->client_myds && m_session->client_myds->myconn)
        return (m_session->client_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF);
    return false;
}

#ifdef PROXYSQL31
bool MySQLFFTO::client_query_attributes() const {
    return m_session && m_session->client_myds && m_session->client_myds->myconn &&
        (m_session->client_myds->myconn->options.client_flag & CLIENT_QUERY_ATTRIBUTES);
}
#endif

void MySQLFFTO::finalize_in_flight_best_effort() {
    if (m_state == AWAITING_RESPONSE && m_query_start_time != 0) {
        unsigned long long duration = monotonic_time() - m_query_start_time;
        report_query_stats(m_current_query, duration, m_affected_rows, m_rows_sent + m_framer_rs_rows);
    }
    m_state = IDLE;
    clear_active_query();
}

void MySQLFFTO::begin_tracked_query(const std::string& query, bool binary_protocol) {
    if (m_state == AWAITING_RESPONSE || m_rs.active()) {
        finalize_in_flight_best_effort();
    }
    m_current_query = query;
    m_query_start_time = monotonic_time();
    m_affected_rows = 0;
    m_rows_sent = 0;
    m_framer_rs_rows = 0;
    m_state = AWAITING_RESPONSE;
    m_rs.begin(binary_protocol, client_deprecate_eof());
}

void MySQLFFTO::process_client_packet(const unsigned char* data, size_t len) {
    if (len == 0) return;
    uint8_t command = data[0];
    if (command == _MYSQL_COM_QUERY) {
        size_t sql_offset = 1;
#ifdef PROXYSQL31
        // A client that negotiated CLIENT_QUERY_ATTRIBUTES sends a parameter block before
        // the SQL text (#6762). Fast forward relays it untouched; only the SQL is observed.
        if (client_query_attributes()) {
            uint64_t attrs_count = 0;
            size_t attrs_len = 0;
            if (!mysql_query_attributes_parse(data + 1, len - 1, &attrs_count, &attrs_len)) {
                // Keep error observability for the relayed command without tracking its bytes as SQL.
                if (is_in_flight_query_state()) finalize_in_flight_best_effort();
                m_pending_prepare_query.clear();
                m_state = AWAITING_UNPARSED_QUERY_RESPONSE;
                return;
            }
            sql_offset += attrs_len;
        }
#endif // PROXYSQL31
        begin_tracked_query(std::string(reinterpret_cast<const char*>(data + sql_offset), len - sql_offset), false);
    } else if (command == _MYSQL_COM_STMT_PREPARE) {
        if (m_state == AWAITING_RESPONSE || m_rs.active()) {
            finalize_in_flight_best_effort();
        }
        m_rs.reset();
        m_pending_prepare_query = std::string(reinterpret_cast<const char*>(data + 1), len - 1);
        m_state = AWAITING_PREPARE_OK;
    } else if (command == _MYSQL_COM_STMT_EXECUTE) {
        if (len >= 5) {
            uint32_t stmt_id; memcpy(&stmt_id, data + 1, 4);
            auto it = m_statements.find(stmt_id);
            if (it != m_statements.end()) {
                begin_tracked_query(it->second.query, true);
            }
        }
    } else if (command == _MYSQL_COM_STMT_FETCH) {
        if (len >= 5) {
            uint32_t stmt_id; memcpy(&stmt_id, data + 1, 4);
            auto it = m_statements.find(stmt_id);
            if (it != m_statements.end()) {
                if (m_rs.active()) {
                    // EXECUTE metadata already left the framer in ReadingRows;
                    // FETCH response rows flow through and accumulate here.
                    return;
                }
                // A FETCH response has no resultset header nor column
                // definitions — only binary rows + a terminator. Resume the
                // framer directly in row-reading state so the first row is
                // not misread as an OK packet, and the terminator completes
                // the EXECUTE-issued query.
                begin_tracked_query(it->second.query, true);
                m_rs.begin_rows(true, client_deprecate_eof(), it->second.column_count);
            }
        }
    } else if (command == _MYSQL_COM_STMT_CLOSE) {
        if (len >= 5) {
            uint32_t stmt_id; memcpy(&stmt_id, data + 1, 4);
            m_statements.erase(stmt_id);
        }
    } else if (command == _MYSQL_COM_QUIT) {
        on_close();
    }
}

void MySQLFFTO::process_server_packet(const unsigned char* data, size_t len) {
    if (len == 0 || m_state == IDLE) return;

#ifdef PROXYSQL31
    if (m_state == AWAITING_UNPARSED_QUERY_RESPONSE) {
        if (data[0] == 0xFF) {
            // Preserve the backend error number without recording text that could include request data.
            report_error(data, len, "Backend rejected a query whose attributes FFTO could not decode");
        }
        m_state = IDLE;
        return;
    }
#endif
    if (m_state == AWAITING_PREPARE_OK) {
        uint8_t first_byte = data[0];
        if (first_byte == 0x00 && len >= 9) {
            uint32_t stmt_id; memcpy(&stmt_id, data + 1, 4);
            // COM_STMT_PREPARE_OK: stmt_id(4) num_columns(2) num_params(2) ...
            uint64_t column_count = (len >= 7) ? (uint64_t)(data[5] | (data[6] << 8)) : 0;
            m_statements[stmt_id] = { m_pending_prepare_query, column_count };
            m_state = IDLE;
            m_pending_prepare_query.clear();
        } else if (first_byte == 0xFF) {
            report_error(data, len);
            m_state = IDLE;
            m_pending_prepare_query.clear();
        }
        return;
    }

    // AWAITING_RESPONSE or framer active
    if (m_state != AWAITING_RESPONSE && !m_rs.active()) return;

    MySQLRSEvent ev = m_rs.on_payload(data, len);

    switch (ev.kind) {
    case MySQLRSEventKind::None:
        // Framer gave up (e.g. malformed OK on first payload) — avoid stuck state.
        if (m_state == AWAITING_RESPONSE && !m_rs.active()) {
            clear_active_query();
            m_state = IDLE;
        }
        break;
    case MySQLRSEventKind::Row:
        // Track partial RS rows for close/finalize; Complete still owns final tally.
        m_framer_rs_rows = ev.rows_sent_total;
        break;
    case MySQLRSEventKind::OKNoResultset:
        m_affected_rows += ev.affected_rows;
        if (!ev.more_results) {
            unsigned long long duration = monotonic_time() - m_query_start_time;
            report_query_stats(m_current_query, duration, m_affected_rows, m_rows_sent);
            m_state = IDLE;
            clear_active_query();
        }
        break;
    case MySQLRSEventKind::ResultsetComplete:
        m_rows_sent += ev.rows_sent_total;
        m_framer_rs_rows = 0;
        if (ev.affected_rows) m_affected_rows += ev.affected_rows;
        if (!ev.more_results) {
            unsigned long long duration = monotonic_time() - m_query_start_time;
            report_query_stats(m_current_query, duration, m_affected_rows, m_rows_sent);
            m_state = IDLE;
            clear_active_query();
        }
        break;
    case MySQLRSEventKind::Error:
        {
            unsigned long long duration = monotonic_time() - m_query_start_time;
            m_rows_sent += ev.rows_sent_total;
            report_query_stats(m_current_query, duration, m_affected_rows, m_rows_sent);
            report_error(data, len);
            m_state = IDLE;
            clear_active_query();
        }
        break;
    }
}

void MySQLFFTO::report_query_stats(const std::string& query, unsigned long long duration_us, uint64_t affected_rows, uint64_t rows_sent) {
    if (query.empty() || !GloMyQPro || !m_session) return;
    if (!m_session->client_myds || !m_session->client_myds->myconn || !m_session->client_myds->myconn->userinfo) return;
    auto* ui = m_session->client_myds->myconn->userinfo;
    if (!ui->username) return;
    char empty_schema[] = "";
    char* schemaname = ui->schemaname ? ui->schemaname : empty_schema;

#ifdef PROXYSQL31
    SQP_par_t qp {};
    parsersql_digest_init_mysql(&qp, query.c_str(), static_cast<int>(query.length()));
    char* digest_text = qp.digest_text;
    char* fst_cmnt = qp.first_comment;
#else
	options opts;
	opts.lowercase = mysql_thread___query_digests_lowercase;
	opts.replace_null = mysql_thread___query_digests_replace_null;
	opts.replace_number = mysql_thread___query_digests_no_digits;
	opts.keep_comment = mysql_thread___query_digests_keep_comment;
	opts.grouping_limit = mysql_thread___query_digests_grouping_limit;
	opts.groups_grouping_limit = mysql_thread___query_digests_groups_grouping_limit;
	opts.max_query_length = mysql_thread___query_digests_max_query_length;

    SQP_par_t qp; memset(&qp, 0, sizeof(qp));
    char* fst_cmnt = NULL;
	char* digest_text = mysql_query_digest_and_first_comment(query.c_str(), query.length(), &fst_cmnt,
		((query.length() < QUERY_DIGEST_BUF) ? qp.buf : NULL), &opts);
#endif
	if (digest_text) {
		qp.digest_text = digest_text;
#ifndef PROXYSQL31
		const int digest_len = static_cast<int>(strnlen(digest_text, mysql_thread___query_digests_max_digest_length));
		qp.digest = SpookyHash::Hash64(digest_text, digest_len, 0);
#endif
	    char* ca = (char*)"";
        if (mysql_thread___query_digests_track_hostname && m_session->client_myds->addr.addr) ca = m_session->client_myds->addr.addr;
        uint64_t hash2; SpookyHash myhash; myhash.Init(19, 3);
        const std::string_view username_view = ui->username ? std::string_view{ui->username} : std::string_view{};
        const size_t username_len = username_view.size();
        myhash.Update(username_view.data(), username_len);
        myhash.Update(&qp.digest, sizeof(qp.digest));
        const std::string_view schemaname_view = schemaname ? std::string_view{schemaname} : std::string_view{};
        const size_t schemaname_len = schemaname_view.size();
        myhash.Update(schemaname_view.data(), schemaname_len);
        myhash.Update(&m_session->current_hostgroup, sizeof(m_session->current_hostgroup));
        const std::string_view ca_view = ca ? std::string_view{ca} : std::string_view{};
        const size_t ca_len = ca_view.size();
        myhash.Update(ca_view.data(), ca_len);
        myhash.Final(&qp.digest_total, &hash2);
        GloMyQPro->update_query_digest(qp.digest_total, qp.digest, qp.digest_text, m_session->current_hostgroup, ui, duration_us, m_session->thread->curtime, ca, affected_rows, rows_sent);
        if (digest_text != qp.buf) free(digest_text);
    }
    if (fst_cmnt) free(fst_cmnt);
}

void MySQLFFTO::report_error(const unsigned char* data, size_t len, const char* message_override) {
    if (!m_session || !MyHGM) return;
    if (!m_session->client_myds || !m_session->client_myds->myconn ||
        !m_session->client_myds->myconn->userinfo) return;

    uint16_t err_no = 0;
    const char* errmsg = nullptr;
    size_t errmsg_len = 0;
    if (!mysql_parse_err_packet(data, len, &err_no, &errmsg, &errmsg_len)) return;

    auto* ui = m_session->client_myds->myconn->userinfo;
    if (!ui->username) return;
    /* schemaname may be unset before COM_INIT_DB; still record the error */
    char* schemaname = ui->schemaname ? ui->schemaname : (char*)"";

    // Build a null-terminated copy of the error message
    std::string msg = message_override ? std::string(message_override) : std::string(errmsg ? errmsg : "", errmsg_len);

    // Get backend server info if available
    char* hostname = (char*)"";
    int port = 0;
    int hostgroup = m_session->current_hostgroup;
    if (m_session->mybe && m_session->mybe->server_myds &&
        m_session->mybe->server_myds->myconn &&
        m_session->mybe->server_myds->myconn->parent) {
        auto* parent = m_session->mybe->server_myds->myconn->parent;
        hostname = parent->address;
        port = parent->port;
        hostgroup = parent->myhgc->hid;
    }

    char* client_addr = (char*)"unknown";
    if (m_session->client_myds->addr.addr) {
        client_addr = m_session->client_myds->addr.addr;
    }

    MyHGM->add_mysql_errors(
        hostgroup, hostname, port,
        ui->username, client_addr, schemaname,
        err_no, (char*)msg.c_str()
    );
}

std::size_t MySQLFFTO::get_buffered_size() const {
	auto buffered = m_client_buffer.size() + m_server_buffer.size();
#ifdef PROXYSQL31
	buffered += m_client_command.size();
#endif
	return buffered;
}
