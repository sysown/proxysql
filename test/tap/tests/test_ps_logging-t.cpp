/**
 * @file test_ps_logging-t.cpp
 * @brief TAP test that verifies the logging of prepared statement parameters
 *		using an extended table definition.
 *
 * This test performs the following steps:
 *   1. Connects to ProxySQL via both a normal (proxy) and admin connection.
 *   2. Configures query logging first to BINARY and then to JSON.
 *   3. Creates a table with many field types:
 *		 - id INT PRIMARY KEY AUTO_INCREMENT
 *		 - col_date DATE
 *		 - col_time TIME
 *		 - col_timestamp TIMESTAMP
 *		 - col_datetime DATETIME
 *		 - col_int INT
 *		 - col_longint BIGINT
 *		 - col_blob BLOB
 *		 - col_decimal DECIMAL(10,2)
 *		 - col_year YEAR
 *		 - col_set SET('a','b','c','d')
 *		 - col_json JSON
 *   4. Inserts 20 rows using a prepared INSERT statement.
 *   5. Issues a series of prepared SELECT statements of the form:
 *		 SELECT * FROM test.prepared_log_test WHERE id=? AND colX = ?
 *	  For each non-key column (col_date, col_time, etc.) a different SELECT is executed.
 *   6. Verifies via stats_mysql_query_digest that the expected INSERT query digest is present.
 *
 * Note: The test assumes that logging format can be switched via:
 *	   SET PROXYSQL_MYSQL_LOGGER_FORMAT='BINARY' or 'JSON' and loaded with
 *	   LOAD MYSQL VARIABLES TO RUNTIME.
*/

#include <chrono>
#include <iostream>
#include <memory>
#include <vector>
#include <string>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <unistd.h>

#include "mysql.h"
#include "mysqld_error.h"

#include "command_line.h"
#include "proxysql_utils.h" // Expects MYSQL_QUERY() macro defined here.
#include "tap.h"
#include "utils.h"

using std::string;
using std::vector;

// Extended table creation query.
string create_table_query_ext() {
	return string(
		"CREATE TABLE test.prepared_log_test ("
		"id INT PRIMARY KEY AUTO_INCREMENT, "
		"col_date DATE DEFAULT '2025-01-01', "		 // DEFAULT date
		"col_time TIME DEFAULT '00:00:00', "			  // DEFAULT time
		"col_timestamp TIMESTAMP DEFAULT '2025-01-01 00:00:00', " // DEFAULT timestamp
		"col_datetime DATETIME DEFAULT '2025-01-01 00:00:00', "   // DEFAULT datetime
		"col_int INT DEFAULT 0, "						 // DEFAULT int
		"col_longint BIGINT DEFAULT 0, "				  // DEFAULT longint
		"col_blob BLOB, "
		"col_decimal DECIMAL(10,2) DEFAULT 0.00, "		// DEFAULT decimal
		"col_year YEAR DEFAULT 2000, "					// DEFAULT year
		"col_set SET('a','b','c','d') DEFAULT 'a', "	  // DEFAULT set
		"col_json JSON"
		") ENGINE=InnoDB"
	);
}

// New function that returns the full table definition with extra data types.
string create_table_query_full() {
	return string(
		"CREATE TABLE test.prepared_log_test_full ("
		"id INT PRIMARY KEY AUTO_INCREMENT, "
		"col_date DATE DEFAULT '2025-01-01', "
		"col_time TIME DEFAULT '00:00:00', "
		"col_timestamp TIMESTAMP DEFAULT '2025-01-01 00:00:00', "
		"col_datetime DATETIME DEFAULT '2025-01-01 00:00:00', "
		"col_int INT DEFAULT 0, "
		"col_tiny TINYINT DEFAULT 0, "				 // TINYINT default
		"col_float FLOAT DEFAULT 0.0, "				  // FLOAT default
		"col_int24 MEDIUMINT DEFAULT 0, "				// MEDIUMINT default
		"col_newdate DATE DEFAULT '2025-01-01', "		 // NEWDATE default
		"col_varchar VARCHAR(50) DEFAULT '', "		   // VARCHAR default
		//"col_bit BIT(8) DEFAULT b'0', "				 // BIT if used
		"col_timestamp2 TIMESTAMP(6) DEFAULT '2025-01-01 00:00:00.000000', "  // TIMESTAMP2 default
		"col_datetime2 DATETIME(6) DEFAULT '2025-01-01 00:00:00.000000', "	// DATETIME2 default
		"col_time2 TIME(6) DEFAULT '00:00:00.000000', "	// TIME2 default
		"col_json_extra JSON, "			  // JSON
		"col_newdecimal DECIMAL(10,3) DEFAULT 0.000, "	 // NEWDECIMAL default
		"col_enum ENUM('x','y','z') DEFAULT 'x', "		 // ENUM default
		"col_set_extra SET('a','b','c') DEFAULT 'a', "	 // SET default
		"col_tiny_blob TINYBLOB, "
		"col_medium_blob MEDIUMBLOB, "
		"col_long_blob LONGBLOB"
		//"col_geometry GEOMETRY DEFAULT NULL"		   // GEOMETRY (or omit DEFAULT if not supported)
		") ENGINE=InnoDB"
	);
}


// Extended INSERT query (inserts into all fields except id).
string insert_query_ext() {
	return string(
		"INSERT INTO test.prepared_log_test ("
		"col_date, col_time, col_timestamp, col_datetime, col_int, col_longint, col_blob, col_decimal, col_year, col_set, col_json"
		") VALUES (?,?,?,?,?,?,?,?,?,?,?)"
	);
}

// Generic SELECT query template: "SELECT * FROM test.prepared_log_test WHERE id=? AND %s=?"
// The second parameter column name is substituted.
string select_query_ext(const string& col_name) {
	return "SELECT * FROM test.prepared_log_test WHERE id=? AND " + col_name + "=?";
}

// Execute a prepared INSERT with extended fields.
bool do_prepared_insert_ext(MYSQL* conn,
							const string& col_date,
							const string& col_time,
							const string& col_timestamp,
							const string& col_datetime,
							int col_int,
							long long col_longint,
							const string& col_blob,
							double col_decimal,
							int col_year,
							const string& col_set,
							const string& col_json,
							int* inserted_id)
{
	MYSQL_STMT* stmt = mysql_stmt_init(conn);
	if (!stmt) {
		diag("mysql_stmt_init failed");
		return false;
	}
	string query = insert_query_ext();
	if (mysql_stmt_prepare(stmt, query.c_str(), query.size())) {
		diag("Extended INSERT prepare failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	MYSQL_BIND bind[11];
	memset(bind, 0, sizeof(bind));

	// Bind col_date (DATE) as string "YYYY-MM-DD".
	bind[0].buffer_type = MYSQL_TYPE_STRING;
	bind[0].buffer = (char*)col_date.c_str();
	unsigned long len_date = col_date.size();
	bind[0].buffer_length = len_date;
	bind[0].length = &len_date;

	// Bind col_time (TIME) as string "HH:MM:SS".
	bind[1].buffer_type = MYSQL_TYPE_STRING;
	bind[1].buffer = (char*)col_time.c_str();
	unsigned long len_time = col_time.size();
	bind[1].buffer_length = len_time;
	bind[1].length = &len_time;

	// Bind col_timestamp (TIMESTAMP) as string.
	bind[2].buffer_type = MYSQL_TYPE_STRING;
	bind[2].buffer = (char*)col_timestamp.c_str();
	unsigned long len_ts = col_timestamp.size();
	bind[2].buffer_length = len_ts;
	bind[2].length = &len_ts;

	// Bind col_datetime (DATETIME) as string.
	bind[3].buffer_type = MYSQL_TYPE_STRING;
	bind[3].buffer = (char*)col_datetime.c_str();
	unsigned long len_dt = col_datetime.size();
	bind[3].buffer_length = len_dt;
	bind[3].length = &len_dt;

	// Bind col_int as LONG.
	bind[4].buffer_type = MYSQL_TYPE_LONG;
	bind[4].buffer = (char*)&col_int;
	bind[4].is_null = 0;
	bind[4].length = 0;

	// Bind col_longint as LONGLONG.
	bind[5].buffer_type = MYSQL_TYPE_LONGLONG;
	bind[5].buffer = (char*)&col_longint;
	bind[5].is_null = 0;
	bind[5].length = 0;

	// Bind col_blob as BLOB.
	bind[6].buffer_type = MYSQL_TYPE_BLOB;
	bind[6].buffer = (char*)col_blob.c_str();
	unsigned long len_blob = col_blob.size();
	bind[6].buffer_length = len_blob;
	bind[6].length = &len_blob;

	// Bind col_decimal as DOUBLE.
	bind[7].buffer_type = MYSQL_TYPE_DOUBLE;
	bind[7].buffer = (char*)&col_decimal;
	bind[7].is_null = 0;
	bind[7].length = 0;

	// Bind col_year as SHORT.
	bind[8].buffer_type = MYSQL_TYPE_SHORT;
	bind[8].buffer = (char*)&col_year;
	bind[8].is_null = 0;
	bind[8].length = 0;

	// Bind col_set as STRING.
	bind[9].buffer_type = MYSQL_TYPE_STRING;
	bind[9].buffer = (char*)col_set.c_str();
	unsigned long len_set = col_set.size();
	bind[9].buffer_length = len_set;
	bind[9].length = &len_set;

	// Bind col_json as STRING.
	bind[10].buffer_type = MYSQL_TYPE_STRING;
	bind[10].buffer = (char*)col_json.c_str();
	unsigned long len_json = col_json.size();
	bind[10].buffer_length = len_json;
	bind[10].length = &len_json;

	if (mysql_stmt_bind_param(stmt, bind)) {
		diag("Extended INSERT bind failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	if (mysql_stmt_execute(stmt)) {
		diag("Extended INSERT execute failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	*inserted_id = (int)mysql_stmt_insert_id(stmt);
	mysql_stmt_close(stmt);
	return true;
}

// New function to execute a prepared INSERT for the full table.
bool do_prepared_insert_full(MYSQL* conn,
	const string& col_date,
	const string& col_time,
	const string& col_timestamp,
	const string& col_datetime,
	int col_int,
	int col_tiny,
	float col_float,
	int col_int24,
	const string& col_newdate,
	const string& col_varchar,
	const string& col_timestamp2,
	const string& col_datetime2,
	const string& col_time2,
	const string& col_json_extra,
	double col_newdecimal,
	const string& col_enum,
	const string& col_set_extra,
	const string& col_tiny_blob,
	const string& col_medium_blob,
	const string& col_long_blob,
	//const string& col_geometry, // e.g. WKT format: "POINT(1 2)"
	int* inserted_id)
	{
	MYSQL_STMT* stmt = mysql_stmt_init(conn);
	if (!stmt) {
		diag("mysql_stmt_init failed");
		return false;
	}
	string query = "INSERT INTO test.prepared_log_test_full ("
				   "col_date, col_time, col_timestamp, col_datetime, col_int, col_tiny, col_float, col_int24, "
				   "col_newdate, col_varchar, col_timestamp2, col_datetime2, col_time2, "
				   "col_json_extra, col_newdecimal, col_enum, col_set_extra, col_tiny_blob, col_medium_blob, col_long_blob"
				   ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
	if (mysql_stmt_prepare(stmt, query.c_str(), query.size())) {
		diag("Full INSERT prepare failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	MYSQL_BIND bind[20];
	memset(bind, 0, sizeof(bind));
	int idx = 0;
	// Bind col_date (DATE)
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_date.c_str();
	unsigned long len0 = col_date.size(); bind[idx].buffer_length = len0; bind[idx].length = &len0; idx++;
	// Bind col_time (TIME)
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_time.c_str();
	unsigned long len1 = col_time.size(); bind[idx].buffer_length = len1; bind[idx].length = &len1; idx++;
	// Bind col_timestamp (TIMESTAMP)
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_timestamp.c_str();
	unsigned long len2 = col_timestamp.size(); bind[idx].buffer_length = len2; bind[idx].length = &len2; idx++;
	// Bind col_datetime (DATETIME)
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_datetime.c_str();
	unsigned long len3 = col_datetime.size(); bind[idx].buffer_length = len3; bind[idx].length = &len3; idx++;
	// Bind col_int (INT)
	bind[idx].buffer_type = MYSQL_TYPE_LONG;
	bind[idx].buffer = (char*)&col_int;
	bind[idx].is_null = 0; bind[idx].length = 0; idx++;
	// Bind col_tiny (TINYINT)
	bind[idx].buffer_type = MYSQL_TYPE_TINY;
	bind[idx].buffer = (char*)&col_tiny;
	bind[idx].is_null = 0; bind[idx].length = 0; idx++;
	// Bind col_float (FLOAT)
	bind[idx].buffer_type = MYSQL_TYPE_FLOAT;
	bind[idx].buffer = (char*)&col_float;
	bind[idx].is_null = 0; bind[idx].length = 0; idx++;
	// Bind col_int24 (MEDIUMINT)
	bind[idx].buffer_type = MYSQL_TYPE_LONG;
	bind[idx].buffer = (char*)&col_int24;
	bind[idx].is_null = 0; bind[idx].length = 0; idx++;
	// Bind col_newdate (DATE) for NEWDATE
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_newdate.c_str();
	unsigned long len8 = col_newdate.size(); bind[idx].buffer_length = len8; bind[idx].length = &len8; idx++;
	// Bind col_varchar (VARCHAR)
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_varchar.c_str();
	unsigned long len9 = col_varchar.size(); bind[idx].buffer_length = len9; bind[idx].length = &len9; idx++;
//	// Bind col_bit (BIT) as string.
//	bind[idx].buffer_type = MYSQL_TYPE_STRING;
//	bind[idx].buffer = (char*)col_bit.c_str();
//	unsigned long len10 = col_bit.size(); bind[idx].buffer_length = len10; bind[idx].length = &len10; idx++;
	// Bind col_timestamp2 (TIMESTAMP2) as string.
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_timestamp2.c_str();
	unsigned long len11 = col_timestamp2.size(); bind[idx].buffer_length = len11; bind[idx].length = &len11; idx++;
	// Bind col_datetime2 (DATETIME2) as string.
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_datetime2.c_str();
	unsigned long len12 = col_datetime2.size(); bind[idx].buffer_length = len12; bind[idx].length = &len12; idx++;
	// Bind col_time2 (TIME2) as string.
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_time2.c_str();
	unsigned long len13 = col_time2.size(); bind[idx].buffer_length = len13; bind[idx].length = &len13; idx++;
	// Bind col_json_extra (JSON)
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_json_extra.c_str();
	unsigned long len14 = col_json_extra.size(); bind[idx].buffer_length = len14; bind[idx].length = &len14; idx++;
	// Bind col_newdecimal (NEWDECIMAL)
	bind[idx].buffer_type = MYSQL_TYPE_DOUBLE;
	bind[idx].buffer = (char*)&col_newdecimal;
	bind[idx].is_null = 0; bind[idx].length = 0; idx++;
	// Bind col_enum (ENUM)
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_enum.c_str();
	unsigned long len16 = col_enum.size(); bind[idx].buffer_length = len16; bind[idx].length = &len16; idx++;
	// Bind col_set_extra (SET)
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_set_extra.c_str();
	unsigned long len17 = col_set_extra.size(); bind[idx].buffer_length = len17; bind[idx].length = &len17; idx++;
	// Bind col_tiny_blob (TINYBLOB)
	bind[idx].buffer_type = MYSQL_TYPE_BLOB;
	bind[idx].buffer = (char*)col_tiny_blob.c_str();
	unsigned long len18 = col_tiny_blob.size(); bind[idx].buffer_length = len18; bind[idx].length = &len18; idx++;
	// Bind col_medium_blob (MEDIUMBLOB)
	bind[idx].buffer_type = MYSQL_TYPE_BLOB;
	bind[idx].buffer = (char*)col_medium_blob.c_str();
	unsigned long len19 = col_medium_blob.size(); bind[idx].buffer_length = len19; bind[idx].length = &len19; idx++;
	// Bind col_long_blob (LONGBLOB)
	bind[idx].buffer_type = MYSQL_TYPE_BLOB;
	bind[idx].buffer = (char*)col_long_blob.c_str();
	unsigned long len20 = col_long_blob.size(); bind[idx].buffer_length = len20; bind[idx].length = &len20; idx++;
//	// Bind col_geometry (GEOMETRY) as string (WKT format)
//	bind[idx].buffer_type = MYSQL_TYPE_STRING;
//	bind[idx].buffer = (char*)col_geometry.c_str();
//	unsigned long len21 = col_geometry.size(); bind[idx].buffer_length = len21; bind[idx].length = &len21; idx++;

	if (mysql_stmt_bind_param(stmt, bind)) {
		diag("Full INSERT bind failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	if (mysql_stmt_execute(stmt)) {
		diag("Full INSERT execute failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	*inserted_id = (int)mysql_stmt_insert_id(stmt);
	mysql_stmt_close(stmt);
	return true;
}

// New function to perform a prepared SELECT from the full table.
// For simplicity, we select by id.
bool do_prepared_select_full(MYSQL* conn, int id, vector<string>& row_values) {
	string query = "SELECT "
				   "col_date, col_time, col_timestamp, col_datetime, col_int, col_tiny, col_float, col_int24, "
				   "col_newdate, col_varchar, col_timestamp2, col_datetime2, col_time2, "
				   "col_json_extra, col_newdecimal, col_enum, col_set_extra, col_tiny_blob, col_medium_blob, col_long_blob "
				   "FROM test.prepared_log_test_full WHERE id=?";
	MYSQL_STMT* stmt = mysql_stmt_init(conn);
	if (!stmt) {
		diag("mysql_stmt_init failed");
		return false;
	}
	if (mysql_stmt_prepare(stmt, query.c_str(), query.size())) {
		diag("Full SELECT prepare failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	MYSQL_BIND param;
	memset(&param, 0, sizeof(param));
	param.buffer_type = MYSQL_TYPE_LONG;
	param.buffer = (char*)&id;
	param.is_null = 0;
	param.length = 0;
	if (mysql_stmt_bind_param(stmt, &param)) {
		diag("Full SELECT bind param failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	if (mysql_stmt_execute(stmt)) {
		diag("Full SELECT execute failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	// Bind 22 result columns.
	const int NUM_COLS = 22;
	char buffers[NUM_COLS][256] = {{0}};
	unsigned long lengths[NUM_COLS] = {0};
	MYSQL_BIND results[NUM_COLS];
	memset(results, 0, sizeof(results));
	for (int i = 0; i < NUM_COLS; i++) {
		results[i].buffer_type = MYSQL_TYPE_STRING;
		results[i].buffer = buffers[i];
		results[i].buffer_length = sizeof(buffers[i]);
		results[i].length = &lengths[i];
	}
	if (mysql_stmt_bind_result(stmt, results)) {
		diag("Full SELECT bind result failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	if (mysql_stmt_store_result(stmt)) {
		diag("Full SELECT store result failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	bool ret = false;
	if (!mysql_stmt_fetch(stmt)) {
		row_values.clear();
		for (int i = 0; i < NUM_COLS; i++) {
			row_values.push_back(string(buffers[i], lengths[i]));
		}
		ret = true;
	}
	mysql_stmt_close(stmt);
	return ret;
}



// Generic function to execute a prepared SELECT with two parameters.
// The query must have two placeholders. The first is an INT (id) and the second is a string.
bool do_prepared_select_generic(MYSQL* conn, string& query, int id, const string& param_value, vector<vector<string>>& rows) {
	// Special-case for col_json: use JSON_EXTRACT to compare the value.
	diag("do_prepared_select_generic: query=%s, id=%d, param_value=%s", query.c_str(), id, param_value.c_str());
	if (query.find("col_json") != string::npos) {
		query = "SELECT * FROM test.prepared_log_test WHERE id=? AND JSON_EXTRACT(col_json, '$.key') = ?";
	}

	MYSQL_STMT* stmt = mysql_stmt_init(conn);
	if (!stmt) {
		diag("mysql_stmt_init failed");
		return false;
	}
	if (mysql_stmt_prepare(stmt, query.c_str(), query.size())) {
		diag("Select prepare failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	// Bind two parameters.
	MYSQL_BIND params[2];
	memset(params, 0, sizeof(params));
	// First parameter: id (INT).
	params[0].buffer_type = MYSQL_TYPE_LONG;
	params[0].buffer = (char*)&id;
	params[0].is_null = 0;
	params[0].length = 0;
	// Second parameter: value (STRING).
	params[1].buffer_type = MYSQL_TYPE_STRING;
	params[1].buffer = (char*)param_value.c_str();
	unsigned long param_len = param_value.size();
	params[1].buffer_length = param_len;
	params[1].length = &param_len;

	if (mysql_stmt_bind_param(stmt, params)) {
		diag("Select bind param failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	if (mysql_stmt_execute(stmt)) {
		diag("Select execute failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	// Bind result columns (all 12 columns).
	int id_res = 0;
	char col_date[32] = {0};
	char col_time[32] = {0};
	char col_timestamp[32] = {0};
	char col_datetime[32] = {0};
	int col_int = 0;
	long long col_longint = 0;
	char col_blob[256] = {0};
	char col_decimal[32] = {0};
	int col_year = 0;
	char col_set[32] = {0};
	char col_json[256] = {0};
	unsigned long lengths[12] = {0};

	MYSQL_BIND results[12];
	memset(results, 0, sizeof(results));
	results[0].buffer_type = MYSQL_TYPE_LONG;
	results[0].buffer = (char*)&id_res;
	results[0].length = &lengths[0];

	results[1].buffer_type = MYSQL_TYPE_STRING;
	results[1].buffer = col_date;
	results[1].buffer_length = sizeof(col_date);
	results[1].length = &lengths[1];

	results[2].buffer_type = MYSQL_TYPE_STRING;
	results[2].buffer = col_time;
	results[2].buffer_length = sizeof(col_time);
	results[2].length = &lengths[2];

	results[3].buffer_type = MYSQL_TYPE_STRING;
	results[3].buffer = col_timestamp;
	results[3].buffer_length = sizeof(col_timestamp);
	results[3].length = &lengths[3];

	results[4].buffer_type = MYSQL_TYPE_STRING;
	results[4].buffer = col_datetime;
	results[4].buffer_length = sizeof(col_datetime);
	results[4].length = &lengths[4];

	results[5].buffer_type = MYSQL_TYPE_LONG;
	results[5].buffer = (char*)&col_int;
	results[5].length = &lengths[5];

	results[6].buffer_type = MYSQL_TYPE_LONGLONG;
	results[6].buffer = (char*)&col_longint;
	results[6].length = &lengths[6];

	results[7].buffer_type = MYSQL_TYPE_STRING;
	results[7].buffer = col_blob;
	results[7].buffer_length = sizeof(col_blob);
	results[7].length = &lengths[7];

	results[8].buffer_type = MYSQL_TYPE_STRING;
	results[8].buffer = col_decimal;
	results[8].buffer_length = sizeof(col_decimal);
	results[8].length = &lengths[8];

	results[9].buffer_type = MYSQL_TYPE_SHORT;
	results[9].buffer = (char*)&col_year;
	results[9].length = &lengths[9];

	results[10].buffer_type = MYSQL_TYPE_STRING;
	results[10].buffer = col_set;
	results[10].buffer_length = sizeof(col_set);
	results[10].length = &lengths[10];

	results[11].buffer_type = MYSQL_TYPE_STRING;
	results[11].buffer = col_json;
	results[11].buffer_length = sizeof(col_json);
	results[11].length = &lengths[11];

	if (mysql_stmt_bind_result(stmt, results)) {
		diag("Select bind result failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	if (mysql_stmt_store_result(stmt)) {
		diag("Select store result failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	while (!mysql_stmt_fetch(stmt)) {
		vector<string> row;
		row.push_back(std::to_string(id_res));
		row.push_back(string(col_date, lengths[1]));
		row.push_back(string(col_time, lengths[2]));
		row.push_back(string(col_timestamp, lengths[3]));
		row.push_back(string(col_datetime, lengths[4]));
		row.push_back(std::to_string(col_int));
		row.push_back(std::to_string(col_longint));
		row.push_back(string(col_blob, lengths[7]));
		row.push_back(string(col_decimal, lengths[8]));
		row.push_back(std::to_string(col_year));
		row.push_back(string(col_set, lengths[10]));
		row.push_back(string(col_json, lengths[11]));
		rows.push_back(row);
	}
	mysql_stmt_close(stmt);
	return true;
}

// Updated table definition: removed TIMESTAMP2, DATETIME2, and TIME2.
string create_table_query_full_types() {
	return string(
		"CREATE TABLE test.prepared_log_test_full_types ("
		"id INT PRIMARY KEY AUTO_INCREMENT, "
		"col_decimal DECIMAL(10,2) DEFAULT 0.00, "	   // DECIMAL default
		"col_tiny TINYINT DEFAULT 0, "					// TINYINT default
		"col_float FLOAT DEFAULT 0.0, "				   // FLOAT default
		"col_timestamp TIMESTAMP DEFAULT '2025-01-01 00:00:00', " // TIMESTAMP default
		"col_int24 MEDIUMINT DEFAULT 0, "				 // MEDIUMINT default
		"col_year YEAR DEFAULT 2000, "					// YEAR default
		"col_newdate DATE DEFAULT '2025-01-01', "		 // NEWDATE default
		"col_varchar VARCHAR(50) DEFAULT '', "			// VARCHAR default
		//"col_bit BIT(8) DEFAULT b'0', "				  // BIT if uncommented
		"col_json JSON, "
		"col_newdecimal DECIMAL(10,3) DEFAULT 0.000, "	  // NEWDECIMAL default
		//"col_enum ENUM('x','y','z') DEFAULT 'x', "		// ENUM if uncommented
		//"col_set SET('a','b','c') DEFAULT 'a', "		  // SET if uncommented
		"col_tiny_blob TINYBLOB, "
		"col_medium_blob MEDIUMBLOB, "
		"col_long_blob LONGBLOB"
		//"col_geometry GEOMETRY DEFAULT NULL"			 // GEOMETRY (if used)
		") ENGINE=InnoDB"
	);
}

// Updated prepared INSERT for the full_types table without TIMESTAMP2, DATETIME2, and TIME2.
bool do_prepared_insert_full_types(MYSQL* conn,
	const string& col_decimal,		   // DECIMAL(10,2) as string
	int col_tiny,						// TINYINT
	float col_float,					 // FLOAT
	const string& col_timestamp,		 // TIMESTAMP as string
	int col_int24,					   // MEDIUMINT
	unsigned short col_year,			 // YEAR as SHORT
	const string& col_newdate,		   // DATE for NEWDATE
	const string& col_varchar,		   // VARCHAR
	//const string& col_bit,			   // BIT as string representation
	// Removed: col_timestamp2, col_datetime2, col_time2.
	const string& col_json,			  // JSON as string
	const string& col_newdecimal,		// NEWDECIMAL as string
	//const string& col_enum,			  // ENUM as string
	//const string& col_set,			   // SET as string
	const string& col_tiny_blob,		 // TINYBLOB as string
	const string& col_medium_blob,	   // MEDIUMBLOB as string
	const string& col_long_blob,		 // LONGBLOB as string
	//const string& col_geometry,		  // GEOMETRY as WKT string (e.g. "POINT(1 2)")
	int* inserted_id)
{
	MYSQL_STMT* stmt = mysql_stmt_init(conn);
	if (!stmt) {
		diag("mysql_stmt_init failed");
		return false;
	}
	string query = "INSERT INTO test.prepared_log_test_full_types ("
				   "col_decimal, col_tiny, col_float, col_timestamp, col_int24, col_year, "
				   "col_newdate, col_varchar, col_json, col_newdecimal, "
				   "col_tiny_blob, col_medium_blob, col_long_blob"
				   ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)";
	if (mysql_stmt_prepare(stmt, query.c_str(), query.size())) {
		diag("Full types INSERT prepare failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}

	MYSQL_BIND bind[13];
	memset(bind, 0, sizeof(bind));
	int idx = 0;
	// 1. col_decimal (DECIMAL) as string.
	bind[idx].buffer_type = MYSQL_TYPE_NEWDECIMAL;
	bind[idx].buffer = (char*)col_decimal.c_str();
	unsigned long len0 = col_decimal.size();
	bind[idx].buffer_length = len0;
	bind[idx].length = &len0;
	idx++;
	// 2. col_tiny (TINYINT)
	bind[idx].buffer_type = MYSQL_TYPE_TINY;
	bind[idx].buffer = (char*)&col_tiny;
	bind[idx].length = 0;
	idx++;
	// 3. col_float (FLOAT)
	bind[idx].buffer_type = MYSQL_TYPE_FLOAT;
	bind[idx].buffer = (char*)&col_float;
	bind[idx].length = 0;
	idx++;
	// 4. col_timestamp (TIMESTAMP) as MYSQL_TIME.
	MYSQL_TIME ts;
	sscanf(col_timestamp.c_str(), "%4d-%2d-%2d %2d:%2d:%2d",
		   &ts.year, &ts.month, &ts.day, &ts.hour, &ts.minute, &ts.second);
	ts.second_part = 0;
	ts.neg = 0;
	bind[idx].buffer_type = MYSQL_TYPE_TIMESTAMP;
	bind[idx].buffer = (char*)&ts;
	bind[idx].buffer_length = sizeof(MYSQL_TIME);
	bind[idx].length = 0;
	idx++;
	// 5. col_int24 (MEDIUMINT) as LONG.
	bind[idx].buffer_type = MYSQL_TYPE_LONG;
	bind[idx].buffer = (char*)&col_int24;
	bind[idx].length = 0;
	idx++;
	// 6. col_year (YEAR) as SHORT.
	bind[idx].buffer_type = MYSQL_TYPE_SHORT;
	bind[idx].buffer = (char*)&col_year;
	bind[idx].length = 0;
	idx++;
	// 7. col_newdate (DATE) using MYSQL_TIME.
	MYSQL_TIME dt;
	sscanf(col_newdate.c_str(), "%4d-%2d-%2d", &dt.year, &dt.month, &dt.day);
	dt.hour = 0;
	dt.minute = 0;
	dt.second = 0;
	dt.second_part = 0;
	dt.neg = 0;
	bind[idx].buffer_type = MYSQL_TYPE_DATE;
	bind[idx].buffer = (char*)&dt;
	bind[idx].buffer_length = sizeof(dt);
	bind[idx].length = 0;
	idx++;
	// 8. col_varchar (VARCHAR)
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_varchar.c_str();
	unsigned long len3 = col_varchar.size();
	bind[idx].buffer_length = len3;
	bind[idx].length = &len3;
	idx++;
/*
	// 9. col_bit (BIT) as string.
	bind[idx].buffer_type = MYSQL_TYPE_STRING;
	bind[idx].buffer = (char*)col_bit.c_str();
	unsigned long len4 = col_bit.size();
	bind[idx].buffer_length = len4;
	bind[idx].length = &len4;
	idx++;
*/
	// 9. col_json (JSON) as string.
	bind[idx].buffer_type = MYSQL_TYPE_JSON;
	bind[idx].buffer = (char*)col_json.c_str();
	unsigned long len5 = col_json.size();
	bind[idx].buffer_length = len5;
	bind[idx].length = &len5;
	idx++;
	// 10. col_newdecimal (NEWDECIMAL)
	bind[idx].buffer_type = MYSQL_TYPE_NEWDECIMAL;
	bind[idx].buffer = (char*)col_newdecimal.c_str();
	unsigned long len6 = col_newdecimal.size();
	bind[idx].buffer_length = len6;
	bind[idx].length = &len6;
	idx++;
	/*
	// 12. col_enum (ENUM) as string.
	bind[idx].buffer_type = MYSQL_TYPE_ENUM;
	bind[idx].buffer = (char*)col_enum.c_str();
	unsigned long len7 = col_enum.size();
	bind[idx].buffer_length = len7;
	bind[idx].length = &len7;
	idx++;
	// 14. col_set (SET) as string.
	bind[idx].buffer_type = MYSQL_TYPE_SET;
	bind[idx].buffer = (char*)col_set.c_str();
	unsigned long len8 = col_set.size();
	bind[idx].buffer_length = len8;
	bind[idx].length = &len8;
	idx++;
	*/
	// 11. col_tiny_blob (TINYBLOB)
	bind[idx].buffer_type = MYSQL_TYPE_BLOB;
	bind[idx].buffer = (char*)col_tiny_blob.c_str();
	unsigned long len9 = col_tiny_blob.size();
	bind[idx].buffer_length = len9;
	bind[idx].length = &len9;
	idx++;
	// 12. col_medium_blob (MEDIUMBLOB)
	bind[idx].buffer_type = MYSQL_TYPE_BLOB;
	bind[idx].buffer = (char*)col_medium_blob.c_str();
	unsigned long len10 = col_medium_blob.size();
	bind[idx].buffer_length = len10;
	bind[idx].length = &len10;
	idx++;
	// 13. col_long_blob (LONGBLOB)
	bind[idx].buffer_type = MYSQL_TYPE_BLOB;
	bind[idx].buffer = (char*)col_long_blob.c_str();
	unsigned long len11 = col_long_blob.size();
	bind[idx].buffer_length = len11;
	bind[idx].length = &len11;
	idx++;
/*
	// 18. col_geometry (GEOMETRY) as string.
	bind[idx].buffer_type = MYSQL_TYPE_GEOMETRY;
	bind[idx].buffer = (char*)col_geometry.c_str();
	unsigned long len12 = col_geometry.size();
	bind[idx].buffer_length = len12;
	bind[idx].length = &len12;
	idx++;
*/
	if (mysql_stmt_bind_param(stmt, bind)) {
		diag("Full types INSERT bind failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	if (mysql_stmt_execute(stmt)) {
		diag("Full types INSERT execute failed: %s", mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
		return false;
	}
	*inserted_id = (int)mysql_stmt_insert_id(stmt);
	mysql_stmt_close(stmt);
	return true;
}

// Keep the admin connection alive through the route guard's destructor retry.
struct MysqlCloseOwner {
	MYSQL* conn;
	explicit MysqlCloseOwner(MYSQL* c) : conn(c) {}
	~MysqlCloseOwner() { if (conn) mysql_close(conn); }
	MysqlCloseOwner(const MysqlCloseOwner&) = delete;
	MysqlCloseOwner& operator=(const MysqlCloseOwner&) = delete;
};


// The names only occur in this test, so the digests and events below are this test's own.
static constexpr char Q_MISSING[] = "SELECT id FROM test.reg_stmt_err_missing WHERE id=?";
static constexpr char Q_DUP[] = "INSERT INTO test.reg_stmt_err_dup (id) VALUES (?)";

// Values of 'log_event_type' (include/proxysql_structs.h) in 'event_type'.
static const int EVENT_STMT_EXECUTE = 18;
static const int EVENT_STMT_PREPARE = 19;

/**
 * @brief Reads one integer from the first row of @p query.
 * @return The value, or INT64_MIN on error, with a diag().
 */
static int64_t query_int(MYSQL* conn, const string& query) {
	ext_val_t<int64_t> res = mysql_query_ext_val(conn, query, INT64_MIN);
	if (res.err) {
		diag("Query failed or returned no value  query=\"%s\" err=%d str=\"%s\"",
			query.c_str(), res.err, res.str.c_str());
		return INT64_MIN;
	}
	return res.val;
}

/**
 * @brief Checks that the times of the digests whose text starts with @p prefix are not negative.
 */
static void check_digest_times(MYSQL* admin, const char* prefix, const char* what, long long exp_count) {
	const string query {
		"SELECT SUM(count_star), MIN(min_time), MIN(max_time), MIN(sum_time), MAX(max_time)"
		" FROM stats_mysql_query_digest WHERE digest_text LIKE '" + string(prefix) + "%'"
	};
	auto [err, rows] = mysql_query_ext_rows(admin, query);
	if (err || rows.size() != 1 || rows[0].size() != 5 || rows[0][0].empty()) {
		ok(false, "%s: digest found in stats_mysql_query_digest (err=%d rows=%zu)", what, err, rows.size());
		ok(false, "%s: digest times are not negative (no digest)", what);
		return;
	}
	const long long count = atoll(rows[0][0].c_str());
	const long long min_min = atoll(rows[0][1].c_str());
	const long long min_max = atoll(rows[0][2].c_str());
	const long long min_sum = atoll(rows[0][3].c_str());
	const long long max_max = atoll(rows[0][4].c_str());
	ok(count == exp_count, "%s: digest found in stats_mysql_query_digest (expected count_star=%lld got %lld)",
		what, exp_count, count);
	// An upper bound only: the real duration depends on the backend. A duration computed
	// against the previous request's end time is negative.
	ok(min_min >= 0 && min_max >= 0 && min_sum >= 0 && max_max < 60LL * 1000 * 1000,
		"%s: digest times are not negative and below 60s (min_time=%lld max_time=%lld..%lld sum_time=%lld)",
		what, min_min, min_max, max_max, min_sum);
}

static void check_fresh_connection(const CommandLine& cl) {
	MYSQL* conn = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	MysqlCloseOwner owner{ conn };
	ok(conn && query_int(conn, "SELECT 1") == 1,
		"A fresh connection answers SELECT 1 after the failed statement");
}

// Force an EXECUTE to prepare its statement on a backend for the first time.
static int test_failed_implicit_prepare(MYSQL* admin, MYSQL* proxy, const CommandLine& cl) {
	MYSQL_QUERY_T(admin, "SET mysql-multiplexing=false");
	MYSQL_QUERY_T(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
	MYSQL* other = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	MysqlCloseOwner other_owner{ other };
	if (!other || query_int(proxy, "SELECT COUNT(*) FROM test.reg_stmt_err_dup") != 1 ||
		query_int(other, "SELECT COUNT(*) FROM test.reg_stmt_err_dup") != 1) {
		diag("Failed to acquire two backend connections for implicit prepare test");
		return EXIT_FAILURE;
	}

	// A unique SQL literal avoids a cache hit on a backend left by a previous test run.
	const string query = "SELECT id FROM test.reg_stmt_err_dup WHERE id = " +
		std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
	std::unique_ptr<MYSQL_STMT, decltype(&mysql_stmt_close)> original(mysql_stmt_init(proxy), &mysql_stmt_close);
	std::unique_ptr<MYSQL_STMT, decltype(&mysql_stmt_close)> cached(mysql_stmt_init(other), &mysql_stmt_close);
	const bool prepared = original && cached &&
		mysql_stmt_prepare(original.get(), query.c_str(), query.size()) == 0 &&
		mysql_stmt_prepare(cached.get(), query.c_str(), query.size()) == 0;
	ok(prepared, "Both clients prepare the same statement, sharing its global metadata");
	if (!prepared) return EXIT_FAILURE;

	// The second client received cached metadata but its backend has never prepared this SQL.
	MYSQL_QUERY_T(other, "DROP TABLE test.reg_stmt_err_dup");
	const int rc = mysql_stmt_execute(cached.get());
	ok(rc != 0 && mysql_stmt_errno(cached.get()) == ER_NO_SUCH_TABLE,
		"EXECUTE fails while implicitly preparing on the second backend (rc=%d errno=%u)",
		rc, mysql_stmt_errno(cached.get()));
	check_fresh_connection(cl);

	MYSQL_QUERY_T(admin, "DUMP EVENTSLOG FROM BUFFER TO MEMORY");
	auto [err, rows] = mysql_query_ext_rows(admin,
		"SELECT event_type, errno, query_digest FROM stats_mysql_query_events WHERE query='" +
		query + "' ORDER BY id");
	ok(err == 0 && rows.size() == 3 && rows[0].size() == 3 && rows[1].size() == 3 && rows[2].size() == 3 &&
		rows[0][0] == "19" && rows[0][1] == "0" && rows[1][0] == "19" && rows[1][1] == "0" &&
		rows[2][0] == "18" && rows[2][1] == "1146" && rows[0][2] != "0x0000000000000000" &&
		rows[0][2] == rows[2][2],
		"Failed implicit PREPARE is logged as an EXECUTE with the original statement digest (rows=%zu err=%d)",
		rows.size(), err);
	return EXIT_SUCCESS;
}

// A backend error must leave valid digest timings and exactly one event per request.
static int test_failed_prepared_statements(MYSQL* admin, const CommandLine& cl) {
	// LogQuery() logs a statement without a matching 'log=1' query rule only with
	// mysql-eventslog_default_log=1, and keeps it in memory only with a buffer.
	MYSQL_QUERY_T(admin, "SET mysql-eventslog_buffer_history_size=1000");
	MYSQL_QUERY_T(admin, "SET mysql-eventslog_default_log=1");
	MYSQL_QUERY_T(admin, "SET mysql-eventslog_rate_limit=1");
	MYSQL_QUERY_T(admin, "SET mysql-eventslog_table_memory_size=10000");
	// Allow ordinary queries on slow CI hosts while still detecting an unsigned underflow.
	MYSQL_QUERY_T(admin, "SET mysql-long_query_time=60000");
	MYSQL_QUERY_T(admin, "SET mysql-query_digests='true'");
	MYSQL_QUERY_T(admin, "LOAD MYSQL VARIABLES TO RUNTIME");

	// Start from an empty buffer and empty digest stats.
	MYSQL_QUERY_T(admin, "DUMP EVENTSLOG FROM BUFFER TO MEMORY");
	const int64_t last_event_id = query_int(admin, "SELECT IFNULL(MAX(id), 0) FROM stats_mysql_query_events");
	if (mysql_query_ext_rows(admin, "SELECT COUNT(*) FROM stats_mysql_query_digest_reset").first) {
		diag("Failed to reset stats_mysql_query_digest: %s", mysql_error(admin));
		return EXIT_FAILURE;
	}
	if (last_event_id == INT64_MIN) {
		diag("Failed to read the starting event id");
		return EXIT_FAILURE;
	}

	MYSQL* proxy = init_mysql_conn(cl.host, cl.port, cl.username, cl.password);
	MysqlCloseOwner proxy_owner{ proxy };
	if (!proxy) {
		diag("Failed to connect to ProxySQL");
		return EXIT_FAILURE;
	}

	MYSQL_QUERY_T(proxy, "DROP TABLE IF EXISTS test.reg_stmt_err_missing");
	MYSQL_QUERY_T(proxy, "DROP TABLE IF EXISTS test.reg_stmt_err_dup");
	MYSQL_QUERY_T(proxy, "CREATE TABLE test.reg_stmt_err_dup (id INT PRIMARY KEY)");
	// Not the digest of Q_DUP: no column list.
	MYSQL_QUERY_T(proxy, "INSERT INTO test.reg_stmt_err_dup VALUES (1)");

	// Fixture DDL can legitimately exceed the slow-query threshold, especially under CI.
	const int64_t slow_before = query_int(admin,
		"SELECT variable_value FROM stats_mysql_global WHERE variable_name='Slow_queries'");
	if (slow_before == INT64_MIN) {
		diag("Failed to read the starting slow-query counter");
		return EXIT_FAILURE;
	}

	// PREPARE that fails on the backend.
	{
		MYSQL_STMT* stmt = mysql_stmt_init(proxy);
		const int rc = mysql_stmt_prepare(stmt, Q_MISSING, sizeof(Q_MISSING) - 1);
		const unsigned int err = mysql_stmt_errno(stmt);
		ok(rc != 0 && err == ER_NO_SUCH_TABLE,
			"PREPARE on a missing table fails with %d (rc=%d errno=%u '%s')",
			ER_NO_SUCH_TABLE, rc, err, mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
	}

	check_fresh_connection(cl);

	// PREPARE that works, EXECUTE that fails on the backend.
	{
		MYSQL_STMT* stmt = mysql_stmt_init(proxy);
		int rc = mysql_stmt_prepare(stmt, Q_DUP, sizeof(Q_DUP) - 1);
		unsigned int err = mysql_stmt_errno(stmt);
		if (rc == 0) {
			int id = 1;
			MYSQL_BIND bind;
			memset(&bind, 0, sizeof(bind));
			bind.buffer_type = MYSQL_TYPE_LONG;
			bind.buffer = &id;
			if (mysql_stmt_bind_param(stmt, &bind) == 0) {
				rc = mysql_stmt_execute(stmt);
				err = mysql_stmt_errno(stmt);
			} else {
				diag("mysql_stmt_bind_param failed: %s", mysql_stmt_error(stmt));
				rc = 0;
				err = 0;
			}
		} else {
			diag("PREPARE of the INSERT failed: %u '%s'", err, mysql_stmt_error(stmt));
		}
		ok(rc != 0 && err == ER_DUP_ENTRY,
			"EXECUTE of a duplicate key INSERT fails with %d (rc=%d errno=%u '%s')",
			ER_DUP_ENTRY, rc, err, mysql_stmt_error(stmt));
		mysql_stmt_close(stmt);
	}

	check_fresh_connection(cl);

	// The session still works after the errors.
	{
		const int64_t one = query_int(proxy, "SELECT 1");
		ok(one == 1, "The session still answers SELECT 1 after the errors (got %lld)", (long long)one);
	}

	check_digest_times(admin, "SELECT id FROM test.reg_stmt_err_missing", "Failed PREPARE", 1);
	// Its PREPARE and its EXECUTE.
	check_digest_times(admin, "INSERT INTO test.reg_stmt_err_dup (id)", "Failed EXECUTE", 2);

	{
		const int64_t slow_after = query_int(admin,
			"SELECT variable_value FROM stats_mysql_global WHERE variable_name='Slow_queries'");
		ok(slow_after == slow_before,
			"Slow_queries did not grow (before=%lld after=%lld)", (long long)slow_before, (long long)slow_after);
	}

	{
		MYSQL_QUERY_T(admin, "DUMP EVENTSLOG FROM BUFFER TO MEMORY");
		const string query {
			"SELECT event_type, errno, end_time >= start_time FROM stats_mysql_query_events"
			" WHERE id > " + std::to_string(last_event_id) +
			" AND event_type IN (" + std::to_string(EVENT_STMT_EXECUTE) + "," + std::to_string(EVENT_STMT_PREPARE) + ")"
			" AND (query LIKE '%reg_stmt_err_missing%' OR query LIKE '%reg_stmt_err_dup%') ORDER BY id"
		};
		auto [err, rows] = mysql_query_ext_rows(admin, query);
		string got {};
		bool times_ok = true;
		for (const auto& row : rows) {
			got += (got.empty() ? "" : ",") + row[0] + ":" + row[1];
			times_ok = times_ok && row[2] == "1";
		}
		// The failed PREPARE, the PREPARE of the INSERT and its failed EXECUTE, each once.
		const string expected { "19:1146,19:0,18:1062" };
		ok(err == 0 && got == expected,
			"The events log has each prepared statement once, with its errno (expected '%s' got '%s' err=%d)",
			expected.c_str(), got.c_str(), err);
		ok(err == 0 && !rows.empty() && times_ok,
			"The logged prepared statements end after they start (rows=%zu)", rows.size());
	}

	const int implicit_prepare_rc = test_failed_implicit_prepare(admin, proxy, cl);
	if (mysql_query(proxy, "DROP TABLE IF EXISTS test.reg_stmt_err_dup")) {
		diag("Failed to drop test.reg_stmt_err_dup: %s", mysql_error(proxy));
	}

	return implicit_prepare_rc;
}

int main(int argc, char** argv) {
	CommandLine cl;
	if (cl.getEnv()) {
		diag("Failed to retrieve required environmental variables.");
		return EXIT_FAILURE;
	}

   // Run test in two logging formats: BINARY and JSON.
   // The test will create a table with many field types and perform prepared statements.
   // The test will verify that the expected INSERT query digest is present in stats_mysql_query_digest.
   // The test will also verify that the SELECT queries return the expected results.
   // The test will use the following logging modes:
   // - BINARY
   // - JSON
   // These modes are defined in the ProxySQL configuration.
   const vector<string> logging_modes = { "BINARY", "JSON" };
	// Insert 20 rows.
   const int NUM_ROWS = 20;
   vector<std::pair<string, string>> select_tests = {
	{ "col_date", "2025-04-01" },
	{ "col_time", "12:34:56" },
	{ "col_timestamp", "2025-04-03 12:34:56" },
	{ "col_datetime", "2025-04-03 12:34:56" },
	{ "col_int", std::to_string(10) },
	{ "col_longint", std::to_string(100) },
	{ "col_blob", "BlobData_1" },
	{ "col_decimal", "1.23" },
	{ "col_year", "2025" },
	{ "col_set", "c,d" },
	{ "col_json", "1" }
	};

	unsigned int p = 0;
	p = NUM_ROWS;
	p += select_tests.size() * 2; // check rows
	p += 1; // check digest
	p += 1; // INSERT on prepared_log_test_full
	p += 1; // SELECT on prepared_log_test_full
	p += 1; // INSERT on prepared_log_test_full_types
	p *= 2; // check logging modes
	p += 16; // failed prepared statements, implicit prepare and session recovery
	plan(p);

   MYSQL* proxy = mysql_init(NULL);
   MYSQL* admin = mysql_init(NULL);
	MysqlCloseOwner admin_owner{ admin };
	if (!mysql_real_connect(admin, cl.host, cl.admin_username, cl.admin_password,
							  NULL, cl.admin_port, NULL, 0)) {
		fprintf(stderr, "Admin connect failed: %s\n", mysql_error(admin));
		return EXIT_FAILURE;
   }
	if (!mysql_real_connect(proxy, cl.host, cl.username, cl.password,
							  NULL, cl.port, NULL, 0)) {
		fprintf(stderr, "Proxy connect failed: %s\n", mysql_error(proxy));
		return EXIT_FAILURE;
	}

	// Reset query digest statistics.
	MYSQL_QUERY(admin, "TRUNCATE stats_mysql_query_digest");

	{
		const char* log_query = "SELECT variable_value FROM global_variables WHERE variable_name LIKE 'mysql-eventslog_filename'";
		if (mysql_query(admin, log_query)) {
			diag("Failed to query logging file setting: %s", mysql_error(admin));
			exit(EXIT_FAILURE);
		}
		MYSQL_RES* res = mysql_store_result(admin);
		if (!res) {
			diag("Failed to store result for logging file setting: %s", mysql_error(admin));
			exit(EXIT_FAILURE);
		}
		int num_rows = mysql_num_rows(res);
		if (num_rows != 1) {
			diag("Expected exactly 1 row for logging file setting query, got %d", num_rows);
			mysql_free_result(res);
			exit(EXIT_FAILURE);
		}
		MYSQL_ROW row = mysql_fetch_row(res);
		if (!row || !row[0] || strlen(row[0]) == 0) {
			diag("Logging to file is not enabled: variable `mysql-eventslog_filename` is empty");
			mysql_free_result(res);
			exit(EXIT_FAILURE);
		}
		mysql_free_result(res);
	}
	// Parameter logging checks must read the writer that accepted the inserts,
	// rather than relying on asynchronous replicas to catch up after a sleep.
	//
	// Query-rule SAVE/LOAD operate on both the rules and fast-routing tables.
	// Keep the pre-install memory state and the runtime state in temporary
	// tables so each can be restored independently, and without SAVE TO DISK.
	struct WriterRouteGuard {
		MYSQL* admin;
		string rule_id;
		const string backup_suffix = "_" + std::to_string(getpid()) + "_" +
			std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
		const string ORIGINAL_RULES = "temp._ps_logging_original_rules" + backup_suffix;
		const string ORIGINAL_FAST_ROUTING = "temp._ps_logging_original_fast_routing" + backup_suffix;
		const string RUNTIME_RULES = "temp._ps_logging_runtime_rules" + backup_suffix;
		const string RUNTIME_FAST_ROUTING = "temp._ps_logging_runtime_fast_routing" + backup_suffix;
		vector<string> owned_backups;
		bool installed = false;
		bool memory_dirty = false;
		bool runtime_may_change = false;
		bool runtime_backup_ready = false;

		bool execute(const string& sql) {
			if (mysql_query(admin, sql.c_str())) {
				diag("Command failed: `%s`: %s", sql.c_str(), mysql_error(admin));
				return false;
			}
			return true;
		}

		bool snapshot(const string& temp_table, const char* table) {
			if (!execute("CREATE TEMPORARY TABLE " + temp_table + " AS SELECT * FROM " + table)) return false;
			owned_backups.push_back(temp_table);
			return true;
		}

		bool replace_from(const char* table, const string& temp_table) {
			return execute(string("DELETE FROM ") + table) &&
				execute(string("INSERT INTO ") + table + " SELECT * FROM " + temp_table);
		}

		bool drop_backups() {
			vector<string> remaining;
			for (const string& table : owned_backups) {
				if (!execute("DROP TABLE IF EXISTS " + table)) remaining.push_back(table);
			}
			owned_backups.swap(remaining);
			return owned_backups.empty();
		}

		bool install(const string& escaped_user, const string& writer_hostgroup) {
			// The shared admin SQLite handle outlives this test process. Use
			// new names so failed-run snapshots remain available for recovery.
			if (!snapshot(ORIGINAL_RULES, "mysql_query_rules") ||
				!snapshot(ORIGINAL_FAST_ROUTING, "mysql_query_rules_fast_routing")) {
				return false;
			}
			memory_dirty = true;

			if (!execute("SAVE MYSQL QUERY RULES FROM RUNTIME")) return false;

			// SAVE replaces both memory tables from runtime. Snapshot that
			// runtime state; runtime itself is still unchanged here.
			if (!snapshot(RUNTIME_RULES, "mysql_query_rules") ||
				!snapshot(RUNTIME_FAST_ROUTING, "mysql_query_rules_fast_routing")) {
				return false;
			}
			runtime_backup_ready = true;

			const string insert_route =
				"INSERT INTO mysql_query_rules(rule_id,active,username,destination_hostgroup,apply) VALUES("
				+ rule_id + ",1,'" + escaped_user + "'," + writer_hostgroup + ",1)";
			if (!execute(insert_route)) return false;

			runtime_may_change = true;
			if (!execute("LOAD MYSQL QUERY RULES TO RUNTIME")) return false;

			installed = true;
			return true;
		}

		bool restore() {
			if (!memory_dirty && !runtime_may_change && !installed) return drop_backups();
			bool ok = true;

			if (runtime_may_change) {
				// Stage the runtime snapshots into both memory tables, then
				// LOAD only if staging fully succeeded.
				const bool staged = runtime_backup_ready &&
					replace_from("mysql_query_rules", RUNTIME_RULES) &&
					replace_from("mysql_query_rules_fast_routing", RUNTIME_FAST_ROUTING);
				if (!staged) {
					diag("Failed to stage runtime query rules into memory; skipping LOAD");
					ok = false;
				} else if (!execute("LOAD MYSQL QUERY RULES TO RUNTIME")) {
					ok = false;
				}
			}

			// Always restore the original memory tables, without LOAD, even
			// when runtime staging or LOAD failed.
			if (memory_dirty) {
				const bool rules_restored = replace_from("mysql_query_rules", ORIGINAL_RULES);
				const bool fast_routing_restored =
					replace_from("mysql_query_rules_fast_routing", ORIGINAL_FAST_ROUTING);
				ok = rules_restored && fast_routing_restored && ok;
			}

			// Keep the dirty flags and temporary backups on failure so the
			// destructor can retry; only clear them after a full restore.
			if (ok) {
				installed = false;
				memory_dirty = false;
				runtime_may_change = false;
				runtime_backup_ready = false;
				return drop_backups();
			}
			return false;
		}

		~WriterRouteGuard() noexcept {
			try {
				restore();
			} catch (const std::exception& e) {
				diag("Failed to restore test-local writer routing: %s", e.what());
			} catch (...) {
				diag("Failed to restore test-local writer routing: unknown exception");
			}
		}
	} route_writer { admin, "" };

	string escaped_user;
	for (const char c : string(cl.username)) {
		escaped_user += c;
		if (c == '\'') escaped_user += '\'';
	}
	const string route_query =
		"SELECT COALESCE((SELECT MIN(rule_id) FROM (SELECT rule_id FROM mysql_query_rules"
		" UNION ALL SELECT rule_id FROM runtime_mysql_query_rules)),0)-1,default_hostgroup"
		" FROM runtime_mysql_users WHERE username='" + escaped_user + "' AND frontend=1 AND active=1 LIMIT 1";
	MYSQL_QUERY(admin, route_query.c_str());
	MYSQL_RES* route_res = mysql_store_result(admin);
	MYSQL_ROW route_row = route_res ? mysql_fetch_row(route_res) : nullptr;
	if (!route_row || !route_row[0] || !route_row[1]) {
		diag("Failed to determine the user's writer hostgroup and a free query-rule ID");
		if (route_res) mysql_free_result(route_res);
		return EXIT_FAILURE;
	}
	route_writer.rule_id = route_row[0];
	const string writer_hostgroup = route_row[1];
	mysql_free_result(route_res);
	if (!route_writer.install(escaped_user, writer_hostgroup)) {
		diag("Failed to install test-local writer routing rule");
		route_writer.restore();
		mysql_close(proxy);
		return EXIT_FAILURE;
	}

	// Run test in two logging formats: BINARY and JSON.
   
	for (auto mode : logging_modes) {
		diag("Configuring logging to %s format", mode.c_str());
		string set_log_mode;
		if (mode == "BINARY") {
			set_log_mode = "SET mysql-eventslog_format=1";
		} else if (mode == "JSON") {
			set_log_mode = "SET mysql-eventslog_format=2";
		}
		MYSQL_QUERY(admin, set_log_mode.c_str());
		MYSQL_QUERY(admin, "SET mysql-eventslog_default_log=1");
		MYSQL_QUERY(admin, "SET mysql-eventslog_stmt_parameters=1");
		MYSQL_QUERY(admin, "LOAD MYSQL VARIABLES TO RUNTIME");
		MYSQL_QUERY(proxy, "DROP TABLE IF EXISTS test.prepared_log_test");
		MYSQL_QUERY(proxy, create_table_query_ext().c_str());
		MYSQL_QUERY(proxy, "DROP TABLE IF EXISTS test.prepared_log_test_full");
		MYSQL_QUERY(proxy, create_table_query_full().c_str());
		
		for (int i = 1; i <= NUM_ROWS; i++) {
			// Use sample values. You may vary these as needed.
			string col_date = string("2025-04-") + (i < 10 ? "0" : "") + std::to_string(i);
			string col_time = "12:34:56";
			string col_timestamp = "2025-04-03 12:34:56";
			string col_datetime = "2025-04-03 12:34:56";
			int col_int = i * 10;
			long long col_longint = i * 100LL;
			string col_blob = "BlobData_" + std::to_string(i);
			double col_decimal = i * 1.23;
			int col_year = 2025;
			string col_set = (i % 2 == 0) ? "a,b" : "c,d";
			string col_json = "{\"key\": \"" + std::to_string(i) + "\"}";
			int inserted_id = 0;
			bool ins_ok = do_prepared_insert_ext(proxy, col_date, col_time, col_timestamp, col_datetime,
												  col_int, col_longint, col_blob, col_decimal,
												  col_year, col_set, col_json, &inserted_id);
			ok(ins_ok, "Extended prepared INSERT executed");
		}

		// For each non-key column, perform a prepared SELECT.
		// We use the first inserted row's id (assumed to be 1) and the value from that column.
		int sel_id = 1;
		vector<vector<string>> rows;
		// Define an array of pairs: {column name, sample value from row 1}
		
		for (auto& test : select_tests) {
			string sel_query = select_query_ext(test.first);
			rows.clear();
			bool sel_ok = do_prepared_select_generic(proxy, sel_query, sel_id, test.second, rows);
			ok(sel_ok, "%s", string("Select by " + test.first + " executed").c_str());
			ok(rows.size() == 1, "%s", string("Select by " + test.first + ( rows.size() == 1 ? "" : " DID NOT") + " returned exactly one row").c_str());
			diag("Select by %s returned %lu row(s) in logging mode %s . Query: \"%s\" . Parameter: %d , %s", 
				 test.first.c_str(), rows.size(), mode.c_str(), sel_query.c_str(), sel_id, test.second.c_str());
		}
		
		// Verify that stats_mysql_query_digest contains the expected INSERT digest.
		string exp_digest = "INSERT INTO test.prepared_log_test (col_date,col_time,col_timestamp,col_datetime,col_int,col_longint,col_blob,col_decimal,col_year,col_set,col_json) VALUES (?,?,?,...)";
		string digest_stats_query = "SELECT count_star from stats_mysql_query_digest WHERE digest_text=\"" + exp_digest + "\"";
		int rc = mysql_query(admin, digest_stats_query.c_str());
		if (rc == 0) {
			MYSQL_RES* myres = mysql_store_result(admin);
			MYSQL_ROW myrow = mysql_fetch_row(myres);
			if (myrow && myrow[0]) {
				int count_star = std::stoi(myrow[0]);
				diag("Digest count for INSERT: %d", count_star);
				ok(count_star > 0, "Query digest count is greater than zero");
			} else {
				diag("Digest not found for expected INSERT query");
				ok(false, "Query digest should be present");
			}
			mysql_free_result(myres);
		} else {
			diag("Failed to query stats_mysql_query_digest: %s", mysql_error(admin));
			ok(false, "Query stats_mysql_query_digest");
		}
		// Insert a single row with sample values.
		int inserted_id = 0;
		bool ins_ok = do_prepared_insert_full(proxy,
							  "2025-04-01",		 // col_date
							  "12:34:56",		   // col_time
							  "2025-04-03 12:34:56",  // col_timestamp
							  "2025-04-03 12:34:56",  // col_datetime
							  100,				  // col_int
							  10,				   // col_tiny
							  1.23f,				// col_float
							  123,				  // col_int24
							  "2025-04-01",		 // col_newdate
							  "TestString",		 // col_varchar
							  //"b'101010'",	   // col_bit (as string)
							  "2025-04-03 12:34:56.123456", // col_timestamp2
							  "2025-04-03 12:34:56.123456", // col_datetime2
							  "12:34:56.123456",	 // col_time2
							  "{\"key\":\"value\"}", // col_json_extra
							  4.567,				// col_newdecimal
							  "x",				  // col_enum
							  "a,b",				// col_set_extra
							  "TinyBlobData",	   // col_tiny_blob
							  "MediumBlobData",	 // col_medium_blob
							  "LongBlobData",	   // col_long_blob
							  //"POINT(1 2)",		 // col_geometry in WKT
							  &inserted_id);
		ok(ins_ok, "Full prepared INSERT executed");
		vector<string> full_row;
		bool sel_ok = do_prepared_select_full(proxy, inserted_id, full_row);
		ok(sel_ok, "Full prepared SELECT executed");
		diag("Full table row values:");
		for (size_t i = 0; i < full_row.size(); i++) {
			diag("Column %zu: '%s'", i, full_row[i].c_str());
		}


		MYSQL_QUERY(proxy, "DROP TABLE IF EXISTS test.prepared_log_test_full_types");
		MYSQL_QUERY(proxy, create_table_query_full_types().c_str());

		// Insert a single row using the updated function.
		int inserted_id_types = 0;
		bool ins_ok_types = do_prepared_insert_full_types(proxy,
			"1.23",						 // col_decimal (DECIMAL(10,2)) as string
			5,							  // col_tiny (TINYINT)
			4.56f,						  // col_float (FLOAT)
			"2025-04-03 12:34:56",		   // col_timestamp (TIMESTAMP) as string
			200,							// col_int24 (MEDIUMINT)
			2025,						   // col_year (YEAR)
			"2025-04-01",				   // col_newdate (DATE)
			"TestType",					 // col_varchar (VARCHAR)
			//"10101010",					 // col_bit (BIT as string)
			"{\"key\":\"value\"}",		  // col_json (JSON)
			"4.567",						// col_newdecimal (NEWDECIMAL) as string
			//"y",							// col_enum (ENUM)
			//"a,b",						  // col_set (SET)
			"TinyBlobData",				 // col_tiny_blob (TINYBLOB)
			"MediumBlobData",			   // col_medium_blob (MEDIUMBLOB)
			"LongBlobData",				 // col_long_blob (LONGBLOB)
			//"POINT(1 2)",				   // col_geometry (GEOMETRY in WKT)
			&inserted_id_types);
		ok(ins_ok_types, "Full types prepared INSERT executed");
		diag("Inserted row id in test.prepared_log_test_full_types: %d", inserted_id_types);
	}

	const int error_logging_rc = test_failed_prepared_statements(admin, cl);
	const bool routing_restored = route_writer.restore();
	mysql_close(proxy);


	return routing_restored && error_logging_rc == EXIT_SUCCESS ? exit_status() : EXIT_FAILURE;
}
