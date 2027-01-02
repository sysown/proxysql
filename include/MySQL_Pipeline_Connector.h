#ifndef __CLASS_MYSQL_PIPELINE_CONNECTOR_H
#define __CLASS_MYSQL_PIPELINE_CONNECTOR_H

#ifdef PROXYSQL31
#include <mysql.h>

namespace mysql_pipeline {
// The ordinary state machine owns the connection throughout both operations.
struct Ordinary {
	bool learn = false;
	bool companion = false;
	bool direct = false;
	bool metadata = false;
	static void set_column_reader(MYSQL*, void (*)(void*, unsigned, unsigned char*, unsigned long), void*);
	unsigned sequence = 0, compressed_sequence = 0;
	unsigned long long row_limit = 0;
	MYSQL* db = nullptr;
	MYSQL_STMT* stmt = nullptr;
	const char* sql = nullptr;
	unsigned long length = 0;
	int error = 0;

	static void send_pair(void*);
	unsigned long read_row();
	int step(int events, void (*run)(void*), void* arg);
	void start_companion();
};

// Exactly one operation may use the connector's coroutine at a time.
// All arguments outlive suspension, including the encoded command.
struct Operation {
	MYSQL* mysql;
	MYSQL_STMT* stmt;
	const char* payload; // null for reading a response
	size_t size;
	MYSQL_RES* result;
	int error;
	bool flush_batch;
	// Only primary text results may use the metadata hook. The worker
	// callbacks check recipient ownership on every invocation.
	void* receiver = nullptr;
	void (*column)(void*, unsigned, unsigned char*, unsigned long) = nullptr;
	void (*metadata_done)(void*) = nullptr;
	void (*row)(void*, unsigned long) = nullptr;
	bool encoded_metadata = false;
	bool encoded_result = false;

	static void read_column(void*, unsigned, unsigned char*, unsigned long);


	static bool begin_batch(MYSQL*);
	// Commands and replies share one network buffer.
	static bool can_write(MYSQL*);
	// Bytes of the reply the connector holds so far.
	size_t buffered() const;

	static void run(void*);
	int step(int events);
};
}
#endif

#endif // __CLASS_MYSQL_PIPELINE_CONNECTOR_H
