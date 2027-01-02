#include "openssl/rand.h"
#include "proxysql.h"
#include "cpp.h"
#include "re2/re2.h"
#include "re2/regexp.h"

#include "MySQL_PreparedStatement.h"
#include "MySQL_Data_Stream.h"
#include "MySQL_Authentication.hpp"
#include "MySQL_LDAP_Authentication.hpp"
#include "MySQL_Variables.h"
#include "Query_Processor_ParserSQL.h"

#include <sstream>

//#include <ma_global.h>

extern MySQL_Authentication *GloMyAuth;
extern MySQL_LDAP_Authentication *GloMyLdapAuth;
extern MySQL_Threads_Handler *GloMTH;

#ifdef PROXYSQLCLICKHOUSE
extern ClickHouse_Authentication *GloClickHouseAuth;
#endif /* PROXYSQLCLICKHOUSE */

#ifdef max_allowed_packet
#undef max_allowed_packet
#endif

#ifndef CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
#define CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA 0x00200000
#endif

#include "proxysql_find_charset.h"


extern "C" char * sha256_crypt_r (const char *key, const char *salt, char *buffer, int buflen);


uint8_t mysql_encode_length(uint64_t len, char *hd);

// A maximum-length payload packet always requires a continuation, including
// an empty terminal packet when the row is an exact multiple of 0xFFFFFF.
static inline unsigned long long mysql_framed_len(unsigned long long length) {
	return length + (length / 0xFFFFFF + 1) * sizeof(mysql_hdr);
}

static constexpr unsigned long long PS_RESULTSET_HEARTBEAT_BYTES = 32ULL * 1024 * 1024;


MySQL_ResultSet::MySQL_ResultSet() {
	buffer = NULL;
	ps_out_params = false;
	stmt_metadata_eof_idx = -1;
	stmt_metadata_eof_offset = 0;
	//reset_pid = true;
}

void MySQL_ResultSet::buffer_init(MySQL_Protocol* myproto) {
	if (buffer==NULL) {
		buffer=(unsigned char *)malloc(RESULTSET_BUFLEN);
	}

	buffer_used=0;
	myprot = myproto;
}

void MySQL_ResultSet::init(MySQL_Protocol *_myprot, MYSQL_RES *_res, MYSQL *_my, MYSQL_STMT *_stmt) {
	start_result(_myprot, _res, _my, _stmt, _my ? mysql_field_count(_my) : mysql_num_fields(_res));
	if (!myprot) return; // mirror
	MySQL_Data_Stream *c_myds = *(myprot->myds);
	PtrSize_t pkt;
	// columns description
	for (unsigned int i=0; i<num_fields; i++) {
		MYSQL_FIELD *field=mysql_fetch_field(result);
		if (c_myds->com_field_list==false) {
			// we are replacing generate_pkt_field() with a more efficient version
			//myprot->generate_pkt_field(false,&pkt.ptr,&pkt.size,sid,field->db,field->table,field->org_table,field->name,field->org_name,field->charsetnr,field->length,field->type,field->flags,field->decimals,false,0,NULL,this);
			myprot->generate_pkt_field2(&pkt.ptr,&pkt.size,sid,field,this);
			resultset_size+=pkt.size;
			sid++;
		} else {
			if (c_myds->com_field_wild==NULL || mywildcmp(c_myds->com_field_wild,field->name)) {
				myprot->generate_pkt_field(false,&pkt.ptr,&pkt.size,sid,field->db,field->table,field->org_table,field->name,field->org_name,field->charsetnr,field->length,field->type,field->flags,field->decimals,true,4,(char *)"null",this);
				resultset_size+=pkt.size;
				sid++;
			}
		}
	}
	finish_metadata();
}

void MySQL_ResultSet::start_result(MySQL_Protocol *_myprot, MYSQL_RES *_res, MYSQL *_my, MYSQL_STMT *_stmt, unsigned int fields) {
	PROXY_TRACE2();
	transfer_started=false;
	resultset_completed=false;
	ps_out_params=false;
	stmt_metadata_eof_idx=-1;
	stmt_metadata_eof_offset=0;
	myprot=_myprot;
	mysql=_my;
	stmt=_stmt;
	if (buffer==NULL) {
	//if (_stmt==NULL) { // we allocate this buffer only for not prepared statements
	// removing the previous assumption. We allocate this buffer also for prepared statements
		buffer=(unsigned char *)malloc(RESULTSET_BUFLEN);
	//}
	}
	buffer_used=0;
	myds=NULL;
	if (myprot) { // if myprot = NULL , this is a mirror
		myds=myprot->get_myds();
	}
	//if (reset_pid==true) {
	sid=0;
	//PSarrayOUT = NULL;
	if (myprot) { // if myprot = NULL , this is a mirror
		sid=myds->pkt_sid+1;
		//PSarrayOUT = new PtrSizeArray(8);
	}
	//}
	//reset_pid=true;
	result=_res;
	resultset_size=0;
	num_rows=0;
	num_fields=fields;
	PtrSize_t pkt;
	// immediately generate the first set of packets
	// columns count
	if (myprot==NULL) {
		return; // this is a mirror
	}
	MySQL_Data_Stream * c_myds = *(myprot->myds);
	if (c_myds->com_field_list==false) {
		myprot->generate_pkt_column_count(false,&pkt.ptr,&pkt.size,sid,num_fields,this);
		sid++;
		resultset_size+=pkt.size;
	}
}

void MySQL_ResultSet::add_encoded_column(unsigned char* data, unsigned long length) {
	unsigned int bytes;
	sid = myprot->generate_pkt_row3(this, &bytes, sid, 0, nullptr, reinterpret_cast<char**>(data), length) + 1;
	resultset_size += bytes;
}

void MySQL_ResultSet::finish_metadata() {
	MySQL_Data_Stream *c_myds = *(myprot->myds);
	deprecate_eof_active = c_myds->myconn && (c_myds->myconn->options.client_flag & CLIENT_DEPRECATE_EOF);

	// first EOF
	unsigned int nTrx=myds->sess->NumActiveTransactions();
	uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
	if (myds->sess->autocommit) setStatus += SERVER_STATUS_AUTOCOMMIT;
	if (mysql) setStatus |= ( mysql->server_status & ~SERVER_STATUS_AUTOCOMMIT ); // get flags from server_status but ignore autocommit
	setStatus = setStatus & ~SERVER_STATUS_CURSOR_EXISTS; // Do not send cursor #1128
//	if (_stmt) { // binary protocol , we also assume we have ALL the resultset
//		myprot->generate_pkt_EOF(false,&pkt.ptr,&pkt.size,sid,0,mysql->server_status|setStatus);
//		sid++;
//		PSarrayOUT.add(pkt.ptr,pkt.size);
//		resultset_size+=pkt.size;
	//} else {
	if (!deprecate_eof_active && myds->com_field_list==false) {
		// If the backend uses CLIENT_DEPRECATE_EOF, suppress warnings in the
		// intermediate EOF. Keep the metadata in the accumulation buffer.
		add_eof(!mysql || (mysql->server_capabilities & CLIENT_DEPRECATE_EOF), true);
	}
	// Set after the EOF above, which takes the server status as it is: when the
	// backend sent the EOF that ends the column definitions, SERVER_PS_OUT_PARAMS
	// marks the OUT parameters of a prepared CALL.
	if (stmt && mysql && (mysql->server_status & SERVER_PS_OUT_PARAMS)) {
		ps_out_params = true;
	}
}

/**
 * @brief Sets SERVER_MORE_RESULTS_EXIST and SERVER_PS_OUT_PARAMS in the EOF that ends the
 *   column definitions of a prepared statement result, as in @p status.
 * @details The server sets both flags in that EOF. A backend connection using
 *   CLIENT_DEPRECATE_EOF does not receive it, so for a client without CLIENT_DEPRECATE_EOF
 *   init() generated it from the status of the previous packet. The packet is still queued
 *   unless the result set was already partially sent (transfer_started).
 * @param status The flags to set.
 */
void MySQL_ResultSet::set_stmt_metadata_eof_status(uint16_t status) {
	if (stmt_metadata_eof_idx < 0 || transfer_started || (unsigned int)stmt_metadata_eof_idx > PSarrayOUT.len) {
		return;
	}
	// The EOF can still be in the accumulation buffer, or within a queued slab.
	unsigned char* data = buffer;
	unsigned int size = buffer_used;
	if ((unsigned int)stmt_metadata_eof_idx < PSarrayOUT.len) {
		const PtrSize_t* pkt = PSarrayOUT.index(stmt_metadata_eof_idx);
		data = static_cast<unsigned char*>(pkt->ptr);
		size = pkt->size;
	}
	if (stmt_metadata_eof_offset > size || size - stmt_metadata_eof_offset < 9) {
		return;
	}
	unsigned char* p = data + stmt_metadata_eof_offset;
	// 4 bytes header, 0xFE, 2 bytes warnings, 2 bytes status
	if (p[0] != 5 || p[1] != 0 || p[2] != 0 || p[4] != 0xFE) {
		return;
	}
	const uint16_t flags = SERVER_MORE_RESULTS_EXIST | SERVER_PS_OUT_PARAMS;
	uint16_t eof_status = p[7] | (p[8] << 8);
	eof_status = (eof_status & ~flags) | (status & flags);
	p[7] = eof_status & 0xFF;
	p[8] = eof_status >> 8;
}


// Remove the queued final EOF so that an error can replace it. The EOF may
// share the last output slab with the preceding rows.
void MySQL_ResultSet::remove_last_eof() {
	PROXY_TRACE2();
	if (!resultset_completed || deprecate_eof_active || PSarrayOUT.len == 0) {
		return;
	}
	PtrSize_t* pkt = PSarrayOUT.index(PSarrayOUT.len - 1);
	if (pkt->size < 9) return;
	const unsigned char* eof = static_cast<const unsigned char*>(pkt->ptr) + pkt->size - 9;
	if (eof[0] != 5 || eof[1] != 0 || eof[2] != 0 || eof[3] != uint8_t(sid - 1) || eof[4] != 0xFE) {
		return;
	}
	if (pkt->size == 9) {
		l_free(pkt->size, pkt->ptr);
		PSarrayOUT.remove_index(PSarrayOUT.len - 1, nullptr);
	} else {
		pkt->size -= 9;
	}
	resultset_size -= 9;
	sid--;
	resultset_completed = false;
}

void MySQL_ResultSet::init_with_stmt(MySQL_Connection *myconn) {
	PROXY_TRACE2();
	assert(stmt);
	MYSQL_STMT *_stmt = stmt;
	MySQL_Data_Stream * c_myds = *(myprot->myds);
	// The rows were read: with CLIENT_DEPRECATE_EOF on the backend connection the OK
	// that ends them carries SERVER_PS_OUT_PARAMS for the OUT parameters of a CALL,
	// and both flags the server set in the EOF the backend did not receive.
	if (mysql->server_status & SERVER_PS_OUT_PARAMS) {
		ps_out_params = true;
	}
	if (stmt_metadata_eof_idx >= 0 && (mysql->server_capabilities & CLIENT_DEPRECATE_EOF)
		&& (mysql->server_status & (SERVER_MORE_RESULTS_EXIST | SERVER_PS_OUT_PARAMS))) {
		set_stmt_metadata_eof_status(mysql->server_status | (ps_out_params ? SERVER_PS_OUT_PARAMS : 0));
	}
		unsigned long long total_size=0;
		MYSQL_ROWS *r=_stmt->result.data;
		if (r) {
			total_size+=mysql_framed_len(r->length);
			while(r->next) {
				r=r->next;
				total_size+=mysql_framed_len(r->length);
			}
#define MAXBUFFSTMT 12*1024*1024  // hardcoded to LESS *very important* than 16MB
			if (total_size < MAXBUFFSTMT) {
				// Keep small binary results in the same slab as the column metadata
				// and any buffered rows. Large results retain their aggregate allocation.
				const bool fits_buffer = total_size <= RESULTSET_BUFLEN - buffer_used;
				if (!fits_buffer) buffer_to_PSarrayOut();
				PtrSize_t pkt;
				pkt.size=total_size;
				pkt.ptr=fits_buffer ? buffer + buffer_used : malloc(pkt.size);
				total_size=0;
				r=_stmt->result.data;
				add_row2(r,(unsigned char *)pkt.ptr);
				total_size+=mysql_framed_len(r->length);
				while(r->next) {
					r=r->next;
					add_row2(r,(unsigned char *)pkt.ptr+total_size);
					total_size+=mysql_framed_len(r->length);
				}
				if (fits_buffer) {
					buffer_used += pkt.size;
				} else {
					PSarrayOUT.add(pkt.ptr,pkt.size);
				}
				if (resultset_size/PS_RESULTSET_HEARTBEAT_BYTES != ((resultset_size+pkt.size)/PS_RESULTSET_HEARTBEAT_BYTES)) {
					// generate a heartbeat every 32 MiB
					unsigned long long curtime=monotonic_time();
					c_myds->sess->thread->atomic_curtime=curtime;
				}
				resultset_size+=pkt.size;
			} else { // this code fixes a bug: resultset larger than 4GB would cause a crash
				buffer_to_PSarrayOut();
				unsigned long long tmp_pkt_size = 0;
				r=_stmt->result.data;
				MYSQL_ROWS * r2 = NULL;
				while (r) {
					if (r->length >= MAXBUFFSTMT) {
						// we have a large row
						// we will send just that
						tmp_pkt_size = mysql_framed_len(r->length);
						PtrSize_t pkt;
						pkt.size=tmp_pkt_size;
						pkt.ptr=malloc(pkt.size);
						add_row2(r,(unsigned char *)pkt.ptr);
						PSarrayOUT.add(pkt.ptr,pkt.size);
						if (resultset_size/PS_RESULTSET_HEARTBEAT_BYTES != ((resultset_size+pkt.size)/PS_RESULTSET_HEARTBEAT_BYTES)) {
							// generate a heartbeat every 32 MiB
							unsigned long long curtime=monotonic_time();
							c_myds->sess->thread->atomic_curtime=curtime;
						}
						resultset_size+=pkt.size;
						r=r->next; // next row
					} else { // we have small row
						r2 = r;
						tmp_pkt_size = 0;
						unsigned int a = 0;
						while (r && (tmp_pkt_size + r->length) < MAXBUFFSTMT) {
							a++;
							tmp_pkt_size += mysql_framed_len(r->length);
							//if (r->next) {
								r = r->next;
							//}
						}
						r = r2; // we reset it back to the beginning
						if (tmp_pkt_size) { // this should always be true
							unsigned long long tmp2 = 0;
							PtrSize_t pkt;
							pkt.size=tmp_pkt_size;
							pkt.ptr=malloc(pkt.size);
							while (tmp2 < tmp_pkt_size) {
								add_row2(r,(unsigned char *)pkt.ptr+tmp2);
								tmp2 += mysql_framed_len(r->length);
								r = r->next;
							}
							PSarrayOUT.add(pkt.ptr,pkt.size);
							if (resultset_size/PS_RESULTSET_HEARTBEAT_BYTES != ((resultset_size+pkt.size)/PS_RESULTSET_HEARTBEAT_BYTES)) {
								// generate a heartbeat every 32 MiB
								unsigned long long curtime=monotonic_time();
								c_myds->sess->thread->atomic_curtime=curtime;
							}
							resultset_size+=pkt.size;
						}
					}
				}
			}
		}
		// The metadata EOF was emitted by init() for legacy clients. Complete
		// the row stream with its final EOF/OK or an ERR packet.
		int myerr = mysql_stmt_errno(_stmt);
		if (myerr) {
			PROXY_TRACE2();
			add_err(myconn->myds);
		} else {
			PROXY_TRACE2();
			add_eof();
		}
}

MySQL_ResultSet::~MySQL_ResultSet() {
	PtrSize_t pkt;
	//if (PSarrayOUT) {
		while (PSarrayOUT.len) {
			PSarrayOUT.remove_index_fast(0,&pkt);
			l_free(pkt.size, pkt.ptr);
		}
		//delete PSarrayOUT;
	//}
	if (buffer) {
		free(buffer);
		buffer=NULL;
	}
	//if (myds) myds->pkt_sid=sid-1;
}

// this function is used for binary protocol
// maybe later on can be adapted for text protocol too
unsigned int MySQL_ResultSet::add_row(MYSQL_ROWS *rows) {
	unsigned int pkt_length=0;
	MYSQL_ROW row = rows->data;
	unsigned long row_length = rows->length;
	// we call generate_pkt_row3 passing row_length
	sid=myprot->generate_pkt_row3(this, &pkt_length, sid, 0, NULL, row, row_length);
	const unsigned long long next_resultset_size = resultset_size + pkt_length;
	if (
		resultset_size / PS_RESULTSET_HEARTBEAT_BYTES != next_resultset_size / PS_RESULTSET_HEARTBEAT_BYTES
		&& myds && myds->sess && myds->sess->thread
	) {
		myds->sess->thread->atomic_curtime = monotonic_time();
	}
	sid++;
	resultset_size = next_resultset_size;
	num_rows++;
	return pkt_length;
}


// this function is used for text protocol
unsigned int MySQL_ResultSet::add_row(MYSQL_ROW row) {
	unsigned long *lengths=mysql_fetch_lengths(result);
	unsigned int pkt_length=0;
	if (myprot) {
		// we call generate_pkt_row3 without passing row_length
		sid=myprot->generate_pkt_row3(this, &pkt_length, sid, num_fields, lengths, row, 0);
	} else {
		unsigned int col=0;
		for (col=0; col<num_fields; col++) {
			pkt_length+=( row[col] ? lengths[col]+mysql_encode_length(lengths[col],NULL) : 1 );
		}
	}
	sid++;
	resultset_size+=pkt_length;
	num_rows++;
	return pkt_length;
}

// add_row2 is perhaps a faster implementation of add_row()
// still experimentatl
// so far, used only for prepared statements
// it assumes that the MYSQL_ROW is an format ready to be sent to the client
unsigned int MySQL_ResultSet::add_row2(MYSQL_ROWS *row, unsigned char *offset) {
	unsigned long length=row->length;
	num_rows++;
	uint8_t pkt_sid=sid;
	if (length < 0xFFFFFF) {
		mysql_hdr myhdr;
		myhdr.pkt_length=length;
		myhdr.pkt_id=pkt_sid;
		memcpy(offset, &myhdr, sizeof(mysql_hdr));
		memcpy(offset+sizeof(mysql_hdr), row->data, row->length);
		pkt_sid++;
	} else {
		unsigned long left=length;
		unsigned long copied=0;
		while (left>=0xFFFFFF) {
			mysql_hdr myhdr;
			myhdr.pkt_length=0xFFFFFF;
			myhdr.pkt_id=pkt_sid;
			pkt_sid++;
			memcpy(offset, &myhdr, sizeof(mysql_hdr));
			offset+=sizeof(mysql_hdr);
			char *o = (char *) row->data;
			o += copied;
			memcpy(offset, o, myhdr.pkt_length);
			offset+=0xFFFFFF;
			// we are writing a large packet (over 16MB), we assume we are always outside the buffer
			copied+=0xFFFFFF;
			left-=0xFFFFFF;
		}
		mysql_hdr myhdr;
		myhdr.pkt_length=left;
		myhdr.pkt_id=pkt_sid;
		pkt_sid++;
		memcpy(offset, &myhdr, sizeof(mysql_hdr));
		offset+=sizeof(mysql_hdr);
		char *o = (char *) row->data;
		o += copied;
		memcpy(offset, o, myhdr.pkt_length);
		// we are writing a large packet (over 16MB), we assume we are always outside the buffer
	}
	sid=pkt_sid;
	return length;
}

void MySQL_ResultSet::add_eof(bool suppress_warning_count, bool metadata) {
	if (myprot) {
		unsigned int nTrx=myds->sess->NumActiveTransactions();
		uint16_t setStatus = (nTrx ? SERVER_STATUS_IN_TRANS : 0 );
		if (myds->sess->autocommit) setStatus += SERVER_STATUS_AUTOCOMMIT;
		if (mysql) setStatus |= ( mysql->server_status & ~SERVER_STATUS_AUTOCOMMIT ); // get flags from server_status but ignore autocommit
		setStatus = setStatus & ~SERVER_STATUS_CURSOR_EXISTS; // Do not send cursor #1128
		//myprot->generate_pkt_EOF(false,&pkt.ptr,&pkt.size,sid,0,mysql->server_status|setStatus);
		//PSarrayOUT->add(pkt.ptr,pkt.size);
		//sid++;
		//resultset_size+=pkt.size;
		if (ps_out_params) {
			// The end of the OUT parameters of a prepared CALL, flagged as the server
			// flags it for this client, whichever form the backend connection received:
			// the OK that replaces the EOF carries SERVER_PS_OUT_PARAMS and
			// SERVER_MORE_RESULTS_EXIST; in the EOF, MySQL clears both (the client
			// library keeps them from the EOF after the column definitions) and
			// MariaDB keeps them.
			if (deprecate_eof_active) {
				setStatus |= SERVER_PS_OUT_PARAMS | SERVER_MORE_RESULTS_EXIST;
			} else if (mysql->server_capabilities & CLIENT_MYSQL) {
				setStatus &= ~(SERVER_PS_OUT_PARAMS | SERVER_MORE_RESULTS_EXIST);
			} else {
				setStatus |= SERVER_PS_OUT_PARAMS | SERVER_MORE_RESULTS_EXIST;
			}
		}
		
		// Note: warnings count will only be sent to the client if mysql-query_digests is enabled
		const MySQL_Backend* _mybe = myds->sess->mybe;
		const MySQL_Data_Stream* _server_myds = (_mybe && _mybe->server_myds) ? _mybe->server_myds : nullptr;
		const MySQL_Connection* _myconn = (_server_myds && _server_myds->myds_type == MYDS_BACKEND && _server_myds->myconn) ?
			_server_myds->myconn : nullptr;
		const unsigned int warning_count = (_myconn && suppress_warning_count == false) ? _myconn->warning_count : 0;
		if (deprecate_eof_active) {
			PtrSize_t pkt;
			myprot->generate_pkt_OK(false, &pkt.ptr, &pkt.size, sid, 0, 0, setStatus, warning_count, NULL, true);
			if (buffer_used && pkt.size <= RESULTSET_BUFLEN - buffer_used) {
				memcpy(buffer + buffer_used, pkt.ptr, pkt.size);
				buffer_used += pkt.size;
				l_free(pkt.size, pkt.ptr);
			} else {
				buffer_to_PSarrayOut();
				PSarrayOUT.add(pkt.ptr, pkt.size);
			}
			resultset_size += pkt.size;
		} else {
			if (buffer_used > RESULTSET_BUFLEN - 9) buffer_to_PSarrayOut();
			if (metadata && stmt) {
				stmt_metadata_eof_idx = PSarrayOUT.len;
				stmt_metadata_eof_offset = buffer_used;
			}
			myprot->generate_pkt_EOF(false, NULL, NULL, sid, warning_count, setStatus, this);
			resultset_size += 9;
		}
		if (!metadata) buffer_to_PSarrayOut();
		sid++;
	}
	resultset_completed=!metadata;
}

void MySQL_ResultSet::add_err(MySQL_Data_Stream *_myds) {
	PtrSize_t pkt;
	if (myprot) {
		MYSQL *_mysql=_myds->myconn->mysql;
		buffer_to_PSarrayOut();
		char sqlstate[10];
		snprintf(sqlstate, sizeof(sqlstate), "%s",mysql_sqlstate(_mysql));
		if (_myds && _myds->killed_at) { // see case #750
			if (_myds->kill_type == 0) {
				myprot->generate_pkt_ERR(false,&pkt.ptr,&pkt.size,sid,1907,sqlstate,(char *)"Query execution was interrupted, query_timeout exceeded");
				MyHGM->p_update_mysql_error_counter(p_mysql_error_type::proxysql, _myds->myconn->parent->myhgc->hid, _myds->myconn->parent->address, _myds->myconn->parent->port, 1907);
			} else {
				myprot->generate_pkt_ERR(false,&pkt.ptr,&pkt.size,sid,1317,sqlstate,(char *)"Query execution was interrupted");
				MyHGM->p_update_mysql_error_counter(p_mysql_error_type::proxysql, _myds->myconn->parent->myhgc->hid, _myds->myconn->parent->address, _myds->myconn->parent->port, 1317);
			}
		} else {
			int myerr = 0;
			// the error code is returned from:
			// - mysql_stmt_errno() if using a prepared statement
			// - mysql_errno() if not using a prepared statement
			if (stmt) {
				myerr = mysql_stmt_errno(stmt);
				myprot->generate_pkt_ERR(false,&pkt.ptr,&pkt.size,sid,myerr,sqlstate,mysql_stmt_error(stmt));
			} else {
				myerr = mysql_errno(_mysql);
				myprot->generate_pkt_ERR(false,&pkt.ptr,&pkt.size,sid,myerr,sqlstate,mysql_error(_mysql));
			}
			// TODO: Check this is a mysql error
			MyHGM->p_update_mysql_error_counter(p_mysql_error_type::mysql, _myds->myconn->parent->myhgc->hid, _myds->myconn->parent->address, _myds->myconn->parent->port, myerr);
		}
		PSarrayOUT.add(pkt.ptr,pkt.size);
		sid++;
		resultset_size+=pkt.size;
	}
	resultset_completed=true;
}

/*
bool MySQL_ResultSet::get_COM_FIELD_LIST_response(PtrSizeArray *PSarrayFinal) {
	transfer_started=true;
	if (myprot) {
	}
	return resultset_completed;
}
*/

/**
 * @brief Queues a partial result once its metadata is ready to send.
 * @param PSarrayFinal The frontend packet queue.
 * @param stmt_info The prepared statement, or null for a text query.
 */
void MySQL_ResultSet::stream_resultset(PtrSizeArray *PSarrayFinal, const MySQL_STMT_Global_info *stmt_info) {
	if (!transfer_started && stmt_metadata_eof_idx >= 0 && (mysql->server_capabilities & CLIENT_DEPRECATE_EOF) &&
		(!stmt_info || !stmt_info->prepare_has_result_columns)) {
		// CALL has no result columns in the prepare response. Partial prepared fetching
		// adds rows only after seeing at least two, so this cannot be the single OUT row.
		// Ordinary CALL result sets are always followed by another response. For other
		// dynamic result sets, wait for the terminating packet that carries the flags.
		if (num_rows == 0 || !stmt_info ||
			parsersql_command_type_mysql(stmt_info->query, stmt_info->query_length) != MYSQL_COM_QUERY_CALL) {
			return;
		}
		set_stmt_metadata_eof_status(SERVER_MORE_RESULTS_EXIST);
	}
	// Publish all ready metadata and rows on the first handoff, including a
	// partial slab that follows queued metadata. Subsequent fetches keep
	// accumulating rows into full slabs.
	if (!transfer_started) {
		buffer_to_PSarrayOut();
	}
	if (PSarrayOUT.len) {
		get_resultset(PSarrayFinal);
	}
}

bool MySQL_ResultSet::get_resultset(PtrSizeArray *PSarrayFinal) {
	transfer_started=true;
	if (myprot) {
		PSarrayFinal->copy_add(&PSarrayOUT,0,PSarrayOUT.len);
		while (PSarrayOUT.len)
			PSarrayOUT.remove_index(PSarrayOUT.len-1,NULL);
	}
	return resultset_completed;
}

void MySQL_ResultSet::buffer_to_PSarrayOut(bool _last) {
	if (buffer_used==0)
		return;	// exit immediately if the buffer is empty
	if (buffer_used < RESULTSET_BUFLEN/2) {
		if (_last == false) {
			buffer=(unsigned char *)realloc(buffer,buffer_used);
		}
	}
	PSarrayOUT.add(buffer,buffer_used);
	if (_last) {
		buffer = NULL;
	} else {
		buffer=(unsigned char *)malloc(RESULTSET_BUFLEN);
	}
	buffer_used=0;
}

unsigned long long MySQL_ResultSet::current_size() {
	unsigned long long intsize=0;
	intsize+=sizeof(MySQL_ResultSet);
	intsize+=RESULTSET_BUFLEN; // size of buffer
	if (PSarrayOUT.len==0)	// see bug #699
		return intsize;
	intsize+=sizeof(PtrSizeArray);
	intsize+=(PSarrayOUT.size*sizeof(PtrSize_t *));
	unsigned int i;
	for (i=0; i<PSarrayOUT.len; i++) {
		PtrSize_t *pkt=PSarrayOUT.index(i);
		if (pkt->size>RESULTSET_BUFLEN) {
			intsize+=pkt->size;
		} else {
			intsize+=RESULTSET_BUFLEN;
		}
	}
	return intsize;
}

/*
my_bool proxy_mysql_stmt_close(MYSQL_STMT* stmt) {
	// Clean internal structures for 'stmt->mysql->stmts'.
	if (stmt->mysql) {
		stmt->mysql->stmts =
			list_delete(stmt->mysql->stmts, &stmt->list);
	}
	// Nullify 'mysql' field to avoid sending a blocking command to the server.
	stmt->mysql = NULL;
	// Perform the regular close operation.
	return mysql_stmt_close(stmt);
}
*/
