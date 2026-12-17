#pragma once
/**
 * @file pgsql_native_drain_fixture.h
 * @brief Lends a fabricated backend connection what native_fetch_result_cont() writes to.
 *
 * The native drain counts every backend reply in Bytes_data_recv (update_bytes_recv()),
 * against the connection's server, its data stream and the thread of that stream's
 * session. A real backend connection always has all three; a unit-test one has none.
 * The scope attaches them and detaches them again, so the rest of the test sees the
 * connection as it built it.
 */

#include "PgSQL_Session.h"
#include "PgSQL_Data_Stream.h"
#include "PgSQL_Connection.h"
#include "PgSQL_HostGroups_Manager.h"
#include "PgSQL_Thread.h"

class PgSQL_Native_Drain_Scope {
public:
	explicit PgSQL_Native_Drain_Scope(PgSQL_Connection* c) : conn(c) {
		sess.thread = &thread;
		sess.connections_handler = true; // keeps the session destructor away from PgHGM
		ds.sess = &sess;
		conn->parent = &srv;
		conn->myds = &ds;
	}
	~PgSQL_Native_Drain_Scope() {
		conn->parent = nullptr;
		conn->myds = nullptr;
	}
	PgSQL_Native_Drain_Scope(const PgSQL_Native_Drain_Scope&) = delete;
	PgSQL_Native_Drain_Scope& operator=(const PgSQL_Native_Drain_Scope&) = delete;

private:
	PgSQL_Connection* conn;
	// Declaration order matters: the stream goes before its session, the session before its thread.
	PgSQL_SrvC srv { (char*)"127.0.0.1", 5432, 1, MYSQL_SERVER_STATUS_ONLINE, 0, 100, 0, 0, 0,
	                 (char*)"native drain unit fixture" };
	PgSQL_Thread thread;
	PgSQL_Session sess;
	PgSQL_Data_Stream ds;
};
