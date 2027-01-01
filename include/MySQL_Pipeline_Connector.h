#ifndef __CLASS_MYSQL_PIPELINE_CONNECTOR_H
#define __CLASS_MYSQL_PIPELINE_CONNECTOR_H

#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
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

	static bool begin_batch(MYSQL*);

	static void run(void*);
	int step(int events);
};
}
#endif

#endif // __CLASS_MYSQL_PIPELINE_CONNECTOR_H
