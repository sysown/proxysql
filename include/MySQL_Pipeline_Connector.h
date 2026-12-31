#pragma once

#if defined(PROXYSQL40) && defined(PROXYSQL_PIPELINE_BENCHMARK)
#include <mysql.h>

namespace mysql_pipeline {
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
