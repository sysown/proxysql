#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "PgSQL_Variables_Validator.h"
#include "libpq-fe.h"

#include <algorithm>
#include <cstring>
#include <cstdlib>
#include <string>

// Helper: validate and check transformed value
static void assert_validates(const pgsql_variable_validator& v, const char* input,
                             bool expected, const char* expected_transformed, const char* msg) {
    char* transformed = nullptr;
    bool result = v.validate(input, &v.params, nullptr, &transformed);
    ok(result == expected, "%s: validate('%s') = %s", msg, input, expected ? "true" : "false");
    if (expected && expected_transformed && transformed) {
        ok(strcmp(transformed, expected_transformed) == 0,
           "%s: transformed('%s') = '%s' (got '%s')", msg, input, expected_transformed, transformed);
    }
    if (transformed) {
        free(transformed);
    }
}

// ============================================================
// Boolean validation tests
// ============================================================

static void test_bool_true_values() {
    assert_validates(pgsql_variable_validator_bool, "1", true, "on", "bool");
    assert_validates(pgsql_variable_validator_bool, "t", true, "on", "bool");
    assert_validates(pgsql_variable_validator_bool, "true", true, "on", "bool");
    assert_validates(pgsql_variable_validator_bool, "on", true, "on", "bool");
    assert_validates(pgsql_variable_validator_bool, "yes", true, "on", "bool");
    assert_validates(pgsql_variable_validator_bool, "TRUE", true, "on", "bool");  // case insensitive
}

static void test_bool_false_values() {
    assert_validates(pgsql_variable_validator_bool, "0", true, "off", "bool");
    assert_validates(pgsql_variable_validator_bool, "f", true, "off", "bool");
    assert_validates(pgsql_variable_validator_bool, "false", true, "off", "bool");
    assert_validates(pgsql_variable_validator_bool, "off", true, "off", "bool");
    assert_validates(pgsql_variable_validator_bool, "no", true, "off", "bool");
}

static void test_bool_invalid() {
    char* transformed = nullptr;
    bool r = pgsql_variable_validator_bool.validate("maybe", &pgsql_variable_validator_bool.params, nullptr, &transformed);
    ok(r == false, "bool: 'maybe' is invalid");
    ok(transformed == nullptr, "bool: invalid value gives null transformed");
    r = pgsql_variable_validator_bool.validate("2", &pgsql_variable_validator_bool.params, nullptr, &transformed);
    ok(r == false, "bool: '2' is invalid");
}

// ============================================================
// Float validation (extra_float_digits: range -15.0 to 3.0)
// ============================================================

static void test_float_valid() {
    assert_validates(pgsql_variable_validator_extra_float_digits, "0", true, nullptr, "float");
    assert_validates(pgsql_variable_validator_extra_float_digits, "3", true, nullptr, "float");
    assert_validates(pgsql_variable_validator_extra_float_digits, "-15", true, nullptr, "float");
    assert_validates(pgsql_variable_validator_extra_float_digits, "1.5", true, nullptr, "float");
}

static void test_float_out_of_range() {
    char* transformed = nullptr;
    bool r = pgsql_variable_validator_extra_float_digits.validate("4", &pgsql_variable_validator_extra_float_digits.params, nullptr, &transformed);
    ok(r == false, "float: 4 out of range (max 3.0)");
    r = pgsql_variable_validator_extra_float_digits.validate("-16", &pgsql_variable_validator_extra_float_digits.params, nullptr, &transformed);
    ok(r == false, "float: -16 out of range (min -15.0)");
}

static void test_float_invalid() {
    char* transformed = nullptr;
    bool r = pgsql_variable_validator_extra_float_digits.validate("abc", &pgsql_variable_validator_extra_float_digits.params, nullptr, &transformed);
    ok(r == false, "float: 'abc' is not a number");
    r = pgsql_variable_validator_extra_float_digits.validate("", &pgsql_variable_validator_extra_float_digits.params, nullptr, &transformed);
    ok(r == false, "float: empty string is invalid");
}

// ============================================================
// String validation (intervalstyle, synchronous_commit, etc.)
// ============================================================

static void test_string_intervalstyle() {
    assert_validates(pgsql_variable_validator_intervalstyle, "postgres", true, "postgres", "intervalstyle");
    assert_validates(pgsql_variable_validator_intervalstyle, "iso_8601", true, "iso_8601", "intervalstyle");
    assert_validates(pgsql_variable_validator_intervalstyle, "POSTGRES", true, "postgres", "intervalstyle");  // case insensitive
}

static void test_string_intervalstyle_invalid() {
    char* transformed = nullptr;
    bool r = pgsql_variable_validator_intervalstyle.validate("invalid_style", &pgsql_variable_validator_intervalstyle.params, nullptr, &transformed);
    ok(r == false, "intervalstyle: 'invalid_style' rejected");
}

static void test_string_synchronous_commit() {
    assert_validates(pgsql_variable_validator_synchronous_commit, "on", true, "on", "sync_commit");
    assert_validates(pgsql_variable_validator_synchronous_commit, "off", true, "off", "sync_commit");
    assert_validates(pgsql_variable_validator_synchronous_commit, "local", true, "local", "sync_commit");
    assert_validates(pgsql_variable_validator_synchronous_commit, "remote_apply", true, "remote_apply", "sync_commit");
}

static void test_string_bytea_output() {
    assert_validates(pgsql_variable_validator_bytea_output, "hex", true, "hex", "bytea");
    assert_validates(pgsql_variable_validator_bytea_output, "escape", true, "escape", "bytea");
}

// ============================================================
// Durations in milliseconds (statement_timeout), with what PostgreSQL 16 shows for each value
// ============================================================
static void test_milliseconds() {
    static const struct { const char* value; const char* shown; } cases[] = {
        { "0", "0" }, { "5000", "5s" }, { "5s", "5s" }, { "1.5min", "90s" }, { "  10 s ", "10s" }, { "0x10", "16ms" },
        { "1h", "1h" }, { "1e3", "1s" }, { "100us", "0" }, { "2147483647", "2147483647ms" },
        { "-1", nullptr }, { "2147483648", nullptr }, { "5 S", nullptr }, { "5 s x", nullptr }, { "", nullptr },
    };
    for (const auto& c : cases) {
        char* shown = nullptr;
        const auto& v = pgsql_variable_validator_milliseconds;
        const bool valid = (*v.validate)(c.value, &v.params, nullptr, &shown);
        const bool as_expected = c.shown ? valid && shown && strcmp(shown, c.shown) == 0 : !valid;
        if (!as_expected) diag("got %s '%s', expected %s", valid ? "valid" : "refused", shown ? shown : "(null)", c.shown ? c.shown : "refused");
        ok(as_expected, "milliseconds: '%s' is %s", c.value, c.shown ? c.shown : "refused");
        free(shown);
    }
}

// ============================================================
// Memory size validation (maintenance_work_mem via v3 validator)
// Range: 1024..2147483647 kB
// ============================================================

static void test_work_mem_basic_units() {
    assert_validates(pgsql_variable_validator_maintenance_work_mem, "1024", true, nullptr, "work_mem");  // default kB
    assert_validates(pgsql_variable_validator_maintenance_work_mem, "1GB", true, nullptr, "work_mem");
    assert_validates(pgsql_variable_validator_maintenance_work_mem, "512MB", true, nullptr, "work_mem");
    assert_validates(pgsql_variable_validator_maintenance_work_mem, "1048576kB", true, nullptr, "work_mem");
}

static void test_work_mem_case_sensitive() {
    assert_validates(pgsql_variable_validator_maintenance_work_mem, "1gb", false, nullptr, "work_mem_case");
    assert_validates(pgsql_variable_validator_maintenance_work_mem, "1Gb", false, nullptr, "work_mem_case");
    assert_validates(pgsql_variable_validator_maintenance_work_mem, "1mb", false, nullptr, "work_mem_case");
    assert_validates(pgsql_variable_validator_maintenance_work_mem, "1Kb", false, nullptr, "work_mem_case");
}

static void test_work_mem_invalid() {
    char* transformed = nullptr;
    // Zero not allowed
    bool r = pgsql_variable_validator_maintenance_work_mem.validate("0", &pgsql_variable_validator_maintenance_work_mem.params, nullptr, &transformed);
    ok(r == false, "work_mem: 0 is invalid");
    // Invalid unit
    r = pgsql_variable_validator_maintenance_work_mem.validate("100XB", &pgsql_variable_validator_maintenance_work_mem.params, nullptr, &transformed);
    ok(r == false, "work_mem: invalid unit 'XB' rejected");
    // Not a number
    r = pgsql_variable_validator_maintenance_work_mem.validate("abc", &pgsql_variable_validator_maintenance_work_mem.params, nullptr, &transformed);
    ok(r == false, "work_mem: 'abc' rejected");
}

// ============================================================
// Search path validation
// ============================================================

static void test_search_path_valid() {
    assert_validates(pgsql_variable_validator_search_path, "public", true, "public", "search_path");
    assert_validates(pgsql_variable_validator_search_path, "public,pg_catalog", true, "public, pg_catalog", "search_path");
}

static void test_search_path_quoted() {
    assert_validates(pgsql_variable_validator_search_path, "\"my schema\"", true, "\"my schema\"", "search_path");
}

static void test_search_path_invalid() {
    char* transformed = nullptr;
    // Starts with digit (not valid identifier)
    bool r = pgsql_variable_validator_search_path.validate("123bad", &pgsql_variable_validator_search_path.params, nullptr, &transformed);
    ok(r == false, "search_path: identifier starting with digit rejected");
}

// ============================================================
// Client encoding validation
// ============================================================

static void test_client_encoding_valid() {
    assert_validates(pgsql_variable_validator_client_encoding, "UTF8", true, "UTF8", "encoding");
    assert_validates(pgsql_variable_validator_client_encoding, "utf8", true, "UTF8", "encoding");  // uppercased
    assert_validates(pgsql_variable_validator_client_encoding, "LATIN1", true, "LATIN1", "encoding");
    // Any spelling PostgreSQL accepts is stored as its standard name. asyncpg sends the
    // quotes as part of the value, and keeping them broke the SET sent to the backend.
    assert_validates(pgsql_variable_validator_client_encoding, "'utf-8'", true, "UTF8", "encoding");
    assert_validates(pgsql_variable_validator_client_encoding, "\"utf8\"", true, "UTF8", "encoding");
    assert_validates(pgsql_variable_validator_client_encoding, "utf-8", true, "UTF8", "encoding");
    assert_validates(pgsql_variable_validator_client_encoding, "iso88591", true, "LATIN1", "encoding");
    assert_validates(pgsql_variable_validator_client_encoding, "unicode", true, "UTF8", "encoding");
    assert_validates(pgsql_variable_validator_client_encoding, "'UNICODE'", true, "UTF8", "encoding");
    // PostgreSQL keeps exactly "UNICODE" as written, for old JDBC drivers.
    assert_validates(pgsql_variable_validator_client_encoding, "UNICODE", true, "UNICODE", "encoding");
}

// pg_encoding_to_char() returns "" past the last encoding id.
static int count_encodings() {
    int n = 0;
    while (*pg_encoding_to_char(n)) n++;
    return n;
}

// Every encoding PostgreSQL knows, by its standard name and lower-cased in quotes as asyncpg
// sends it, must be stored as the standard name.
static void test_client_encoding_every_encoding(int count) {
    for (int enc = 0; enc < count; enc++) {
        const std::string name = pg_encoding_to_char(enc);
        std::string quoted = "'" + name + "'";
        std::transform(quoted.begin(), quoted.end(), quoted.begin(), ::tolower);
        assert_validates(pgsql_variable_validator_client_encoding, name.c_str(), true, name.c_str(), "encoding");
        assert_validates(pgsql_variable_validator_client_encoding, quoted.c_str(), true, name.c_str(), "encoding");
    }
}

static void test_client_encoding_invalid() {
    char* transformed = nullptr;
    bool r = pgsql_variable_validator_client_encoding.validate("NONEXISTENT_ENCODING", &pgsql_variable_validator_client_encoding.params, nullptr, &transformed);
    ok(r == false, "encoding: nonexistent encoding rejected");
}

// ============================================================
// TimeZone validation
// ============================================================

static void test_timezone_valid() {
    const char* names[] = {
        // zone names, in any case, with the optional leading ':'
        "UTC", "utc", "Etc/UTC", "Europe/Berlin", "EUROPE/BERLIN", "America/Argentina/Buenos_Aires",
        "America/Port-au-Prince", "Etc/GMT+3", ":UTC",
        // POSIX rules
        "PST8PDT", "EST5EDT,M3.2.0,M11.1.0", "EST5EDT,M3.2.0/2,M11.1.0/2:00:00", "CET-1CEST,M3.5.0,M10.5.0/3",
        "EST5EDT,J60,J300", "UTC+3", "UTC+03:30", "<-03>3", "<+0330>-3:30", "<+03>3<+04>,M3.2.0,M11.1.0",
        "<<+03>3",
        // hours, up to just under 168, in any form strtod() reads
        "0", "-7", "+7", "5.5", "-3.5", ".5", "5.", "1e1", "0x5", "167", "-167.99",
        // well-formed: only the backend knows whether it has the zone (EST is gone from newer tzdata)
        "Invalid/Zone", "PST", "EST",
    };
    for (const char* name : names) {
        assert_validates(pgsql_variable_validator_timezone, name, true, nullptr, "timezone");
    }
}

static void test_timezone_invalid() {
    const std::string too_long(256, 'A');
    const char* values[] = {
        "'UTC'", "America/New York", "UTC\t", "UTC;", "", too_long.c_str(),
        // any INTERVAL, valid or not: a SET with one is forwarded before this check, and at login
        // or as pgsql-default_timezone it cannot be applied again on another backend connection
        "INTERVAL '+02:30'", "interval '1' hour", "INTERVAL ''+02:30''", "INTERVAL'1'", "INTERVAL '2 hours'",
        "INTERVAL '1''2'", "INTERVAL '+02:30' DAY", "INTERVAL+3",
        // Word-like suffixes must be refused after the SET handler skips its INTERVAL lock.
        "INTERVALfoo", "INTERVAL_foo",
        // LOCAL: SET TIME ZONE LOCAL is handled as DEFAULT, and as a value PostgreSQL refuses it
        "LOCAL", "local",
        // PostgreSQL accepts these two, but no real client sends them
        " 5", "5 ",
        // numbers PostgreSQL refuses as hours: 168 and over, infinity, NaN
        "168", "-168", "1e400", "0xA8", "inf", "-inf", "Infinity", "NaN",
        // paths that can never name a zone file
        "/etc/localtime", ":/etc/localtime", "Europe//Rome", "../UTC", "Europe/../Europe/Rome", ".UTC", ":", "::UTC",
        // a POSIX abbreviation opened with '<' and never closed
        "<+03", "<+03>3<+04", "UTC<",
    };
    for (const char* value : values) {
        assert_validates(pgsql_variable_validator_timezone, value, false, nullptr, "timezone");
    }
}

int main() {
    const int encodings = count_encodings();
    if (encodings == 0) {
        BAIL_OUT("pg_encoding_to_char() returned no encodings");
    }
    // Include the 73 TimeZone checks alongside the dynamic encoding checks.
    plan(179 + 4 * encodings);
    test_init_minimal();

    test_milliseconds();                    // 15
    test_bool_true_values();                // 12 (6 inputs x 2 assertions each)
    test_bool_false_values();               // 10 (5 inputs x 2 assertions each)
    test_bool_invalid();                    // 3
    test_float_valid();                     // 4 (validate only, no transform check)
    test_float_out_of_range();              // 2
    test_float_invalid();                   // 2
    test_string_intervalstyle();            // 6 (3 inputs x 2)
    test_string_intervalstyle_invalid();    // 1
    test_string_synchronous_commit();       // 8 (4 inputs x 2)
    test_string_bytea_output();             // 4 (2 inputs x 2)
    test_work_mem_basic_units();            // 4 (validate only)
    test_work_mem_case_sensitive();         // 4 (validate only)
    test_work_mem_invalid();                // 3
    test_search_path_valid();               // 4 (2 inputs x 2)
    test_search_path_quoted();              // 2
    test_search_path_invalid();             // 1
    test_client_encoding_valid();           // 20 (10 inputs x 2)
    test_client_encoding_every_encoding(encodings); // 4 per encoding (2 spellings x 2)
    test_client_encoding_invalid();         // 1
    test_timezone_valid();                  // 34 (validate only)
    test_timezone_invalid();                // 37

    // Note: assert_validates calls ok() once for validate result,
    // and once more for transform comparison when expected_transformed != nullptr.
    // Adjust plan count after first run if assertions differ.

    test_cleanup_minimal();
    return exit_status();
}
