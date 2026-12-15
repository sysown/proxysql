/**
 * @file proxy_protocol_unit-t.cpp
 * @brief Unit tests for ProxyProtocolInfo: header parsing, subnet validation,
 *        and network matching.
 *
 * Tests the public methods of ProxyProtocolInfo:
 *   - parseProxyProtocolHeader()
 *   - is_valid_subnet() / is_valid_subnet_list()
 *   - is_in_network()
 *   - is_client_in_any_subnet()
 *
 * These functions have no global state dependencies and are linked
 * from libproxysql.a via the unit test harness.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "proxy_protocol_info.h"

#include <cstring>
#include <string>
#include <arpa/inet.h>

// Helper: create a sockaddr_in for IPv4 testing
static struct sockaddr_in make_ipv4(const char *ip) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    inet_pton(AF_INET, ip, &addr.sin_addr);
    return addr;
}

// Helper: create a sockaddr_in6 for IPv6 testing
static struct sockaddr_in6 make_ipv6(const char *ip) {
    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    inet_pton(AF_INET6, ip, &addr.sin6_addr);
    return addr;
}

// ============================================================
// parseProxyProtocolHeader() tests
// ============================================================

static void test_parse_valid_tcp4() {
    const char *header = "PROXY TCP4 192.168.1.1 10.0.0.1 12345 3306\r\n";
    ProxyProtocolInfo ppi;
    bool result = ppi.parseProxyProtocolHeader(header, strlen(header));
    ok(result == true, "parseProxyProtocol: valid TCP4 header parsed");
}

static void test_parse_valid_tcp6() {
    const char *header = "PROXY TCP6 ::1 ::1 12345 3306\r\n";
    ProxyProtocolInfo ppi;
    bool result = ppi.parseProxyProtocolHeader(header, strlen(header));
    ok(result == true, "parseProxyProtocol: valid TCP6 header parsed");
}

static void test_parse_unknown() {
    // GHSA-gw94-85m2-x8v2: PP1 UNKNOWN frames signal that the upstream
    // proxy does not know the client identity. The receiver MUST ignore
    // any trailing fields. The parser returns false (so the caller does
    // not override addr.addr) and sets header_was_unknown=true so the
    // caller can distinguish "spec-compliant skip" from "malformed".
    const char *header = "PROXY UNKNOWN\r\n";
    ProxyProtocolInfo ppi;
    bool result = ppi.parseProxyProtocolHeader(header, strlen(header));
    ok(result == false, "parseProxyProtocol: UNKNOWN returns false");
    ok(ppi.header_was_unknown == true, "parseProxyProtocol: UNKNOWN sets header_was_unknown");
    ok(ppi.source_address[0] == '\0', "parseProxyProtocol: UNKNOWN leaves source_address empty");
}

static void test_parse_unknown_spoof_payload() {
    // GHSA-gw94-85m2-x8v2 PoC payload: peer claims source IP 10.0.0.5
    // after the UNKNOWN token. The parser MUST ignore the trailing
    // address fields and NOT write "10.0.0.5" anywhere.
    const char *header = "PROXY UNKNOWN 10.0.0.5 1.2.3.4 12345 3306\r\n";
    ProxyProtocolInfo ppi;
    bool result = ppi.parseProxyProtocolHeader(header, strlen(header));
    ok(result == false, "parseProxyProtocol: UNKNOWN+spoofed addresses returns false");
    ok(ppi.header_was_unknown == true, "parseProxyProtocol: UNKNOWN+spoofed sets header_was_unknown");
    ok(strcmp(ppi.source_address, "10.0.0.5") != 0,
       "parseProxyProtocol: UNKNOWN+spoofed source_address is NOT '10.0.0.5' (security: forged IP not parsed)");
    ok(ppi.source_address[0] == '\0',
       "parseProxyProtocol: UNKNOWN+spoofed source_address is empty");
}

static void test_parse_unknown_bogus_token() {
    // The byte after "UNKNOWN" must be ' ' or '\r'. A token like
    // "UNKNOWNFOO" must be rejected outright (not treated as UNKNOWN).
    const char *header = "PROXY UNKNOWNFOO 10.0.0.5 1.2.3.4 12345 3306\r\n";
    ProxyProtocolInfo ppi;
    bool result = ppi.parseProxyProtocolHeader(header, strlen(header));
    ok(result == false, "parseProxyProtocol: UNKNOWNFOO returns false");
    ok(ppi.header_was_unknown == false,
       "parseProxyProtocol: UNKNOWNFOO does NOT set header_was_unknown");
}

static void test_parse_tcp4_prefix_match_rejected() {
    // GHSA-gw94-85m2-x8v2 (secondary): the previous 4-byte memcmp let
    // "TCP4xyz" through. The protocol token must be followed by ' '.
    const char *header = "PROXY TCP4xyz 10.0.0.5 1.2.3.4 12345 3306\r\n";
    ProxyProtocolInfo ppi;
    bool result = ppi.parseProxyProtocolHeader(header, strlen(header));
    ok(result == false, "parseProxyProtocol: 'TCP4xyz' bogus protocol token rejected");
    ok(strcmp(ppi.source_address, "10.0.0.5") != 0,
       "parseProxyProtocol: 'TCP4xyz' did not write 10.0.0.5 into source_address");
}

static void test_parse_tcp4_valid_source() {
    // Sanity check: legitimate TCP4 still parses source_address correctly.
    const char *header = "PROXY TCP4 192.168.1.1 10.0.0.1 12345 3306\r\n";
    ProxyProtocolInfo ppi;
    bool result = ppi.parseProxyProtocolHeader(header, strlen(header));
    ok(result == true, "parseProxyProtocol: TCP4 returns true");
    ok(strcmp(ppi.source_address, "192.168.1.1") == 0,
       "parseProxyProtocol: TCP4 source_address parsed as 192.168.1.1");
    ok(ppi.header_was_unknown == false,
       "parseProxyProtocol: TCP4 does NOT set header_was_unknown");
}

static void test_parse_invalid_prefix() {
    const char *header = "NOTPROXY TCP4 1.2.3.4 5.6.7.8 100 200\r\n";
    ProxyProtocolInfo ppi;
    bool result = ppi.parseProxyProtocolHeader(header, strlen(header));
    ok(result == false, "parseProxyProtocol: invalid prefix rejected");
}

static void test_parse_empty() {
    ProxyProtocolInfo ppi;
    bool result = ppi.parseProxyProtocolHeader("", 0);
    ok(result == false, "parseProxyProtocol: empty packet rejected");
}

static bool parse_fails(const char* header) {
    ProxyProtocolInfo ppi;
    const bool rc = ppi.parseProxyProtocolHeader(header, strlen(header));
    // A rejected header must leave no address behind for a caller to use by mistake.
    return rc == false && ppi.header_was_unknown == false && ppi.source_address[0] == '\0';
}

static void test_parse_strict_fields() {
    // Addresses must be literals of the announced family: a token such as "not-an-ip" used to
    // be accepted and published as the client address.
    ok(parse_fails("PROXY TCP4 not-an-ip 192.0.2.20 1234 6133\r\n"), "parseProxyProtocol: non-numeric source address rejected");
    ok(parse_fails("PROXY TCP4 192.0.2.10 not-an-ip 1234 6133\r\n"), "parseProxyProtocol: non-numeric destination address rejected");
    ok(parse_fails("PROXY TCP4 2001:db8::1 2001:db8::2 1234 6133\r\n"), "parseProxyProtocol: IPv6 addresses in a TCP4 header rejected");
    ok(parse_fails("PROXY TCP6 192.0.2.10 192.0.2.20 1234 6133\r\n"), "parseProxyProtocol: IPv4 addresses in a TCP6 header rejected");
    ok(parse_fails("PROXY TCP4 192.0.2.256 192.0.2.20 1234 6133\r\n"), "parseProxyProtocol: out-of-range IPv4 octet rejected");
    // Ports are decimal numbers up to 65535; sscanf(%hu) used to wrap larger values.
    ok(parse_fails("PROXY TCP4 192.0.2.10 192.0.2.20 65536 6133\r\n"), "parseProxyProtocol: source port 65536 rejected");
    ok(parse_fails("PROXY TCP4 192.0.2.10 192.0.2.20 1234 99999999\r\n"), "parseProxyProtocol: 8-digit destination port rejected");
    ok(parse_fails("PROXY TCP4 192.0.2.10 192.0.2.20 12a4 6133\r\n"), "parseProxyProtocol: non-numeric port rejected");
    ok(parse_fails("PROXY TCP4 192.0.2.10 192.0.2.20 -1 6133\r\n"), "parseProxyProtocol: negative port rejected");
    ok(parse_fails("PROXY TCP4 192.0.2.10 192.0.2.20 1234\r\n"), "parseProxyProtocol: missing destination port rejected");
    // The PROXY protocol writes ports without leading zeroes; "0" itself is valid (see the TCP6 case).
    ok(parse_fails("PROXY TCP4 192.0.2.10 192.0.2.20 080 6133\r\n"), "parseProxyProtocol: source port with a leading zero rejected");
    ok(parse_fails("PROXY TCP4 192.0.2.10 192.0.2.20 1234 00\r\n"), "parseProxyProtocol: destination port 00 rejected");
    // inet_pton() stops at a NUL byte: the rest of the token must not be ignored.
    {
        const char src_nul[] = "PROXY TCP4 192.0.2.10\0junk 192.0.2.20 1234 6133\r\n";
        const char dst_nul[] = "PROXY TCP4 192.0.2.10 192.0.2.20\0junk 1234 6133\r\n";
        ProxyProtocolInfo a, b;
        ok(a.parseProxyProtocolHeader(src_nul, sizeof(src_nul) - 1) == false && a.source_address[0] == '\0',
           "parseProxyProtocol: NUL byte inside the source address rejected");
        ok(b.parseProxyProtocolHeader(dst_nul, sizeof(dst_nul) - 1) == false && b.source_address[0] == '\0',
           "parseProxyProtocol: NUL byte inside the destination address rejected");
    }
    // Exactly one space between fields, and nothing after the last one.
    ok(parse_fails("PROXY TCP4 192.0.2.10  192.0.2.20 1234 6133\r\n"), "parseProxyProtocol: two spaces between fields rejected");
    ok(parse_fails("PROXY TCP4 192.0.2.10 192.0.2.20 1234 6133 extra\r\n"), "parseProxyProtocol: trailing field rejected");
    ok(parse_fails("PROXY TCP4 192.0.2.10 192.0.2.20 1234 6133\n"), "parseProxyProtocol: line not ended by CRLF rejected");

    const char* header = "PROXY TCP6 2001:db8::10 2001:db8::20 65535 0\r\n";
    ProxyProtocolInfo ppi;
    const bool rc = ppi.parseProxyProtocolHeader(header, strlen(header));
    ok(rc == true && strcmp(ppi.source_address, "2001:db8::10") == 0 && strcmp(ppi.destination_address, "2001:db8::20") == 0
       && ppi.source_port == 65535 && ppi.destination_port == 0,
       "parseProxyProtocol: TCP6 addresses and the port limits 65535 and 0 parsed");
}

// ============================================================
// is_valid_subnet() / is_valid_subnet_list() tests
// ============================================================

static void test_subnet_hardening() {
    ProxyProtocolInfo ppi;
    // The prefix used to be read with %hhu: 256 wrapped to 0 and the subnet matched everything.
    ok(ppi.is_valid_subnet("::1/256") == false, "is_valid_subnet: ::1/256 rejected (prefix does not wrap)");
    ok(ppi.is_valid_subnet("::1/129") == false, "is_valid_subnet: IPv6 prefix 129 rejected");
    ok(ppi.is_valid_subnet("192.0.2.0/33") == false, "is_valid_subnet: IPv4 prefix 33 rejected");
    ok(ppi.is_valid_subnet("192.0.2.0/64") == false, "is_valid_subnet: IPv4 prefix 64 rejected");
    ok(ppi.is_valid_subnet("192.0.2.0/1000") == false, "is_valid_subnet: 4-digit prefix rejected");
    ok(ppi.is_valid_subnet("192.0.2.0/-1") == false, "is_valid_subnet: negative prefix rejected");
    ok(ppi.is_valid_subnet("192.0.2.0/8abc") == false, "is_valid_subnet: characters after the prefix rejected");
    ok(ppi.is_valid_subnet("192.0.2.0/") == false, "is_valid_subnet: empty prefix rejected");
    ok(ppi.is_valid_subnet("/8") == false, "is_valid_subnet: empty address rejected");
    // The address used to be copied into a 46-byte buffer with no limit.
    const std::string long_token = std::string(80, '1') + "/32";
    ok(ppi.is_valid_subnet(long_token.c_str()) == false, "is_valid_subnet: 80-character address rejected");
    const std::string huge_token = std::string(4096, 'a') + "/32";
    ok(ppi.is_valid_subnet(huge_token.c_str()) == false, "is_valid_subnet: 4096-character address rejected");
    ok(ppi.is_valid_subnet_list(("10.0.0.0/8," + long_token).c_str()) == false, "is_valid_subnet_list: a list with an oversized token rejected");
    // Still valid.
    ok(ppi.is_valid_subnet("::/0") == true, "is_valid_subnet: ::/0 valid");
    ok(ppi.is_valid_subnet("192.0.2.1/32") == true, "is_valid_subnet: IPv4 /32 valid");
    ok(ppi.is_valid_subnet("2001:db8::1/128") == true, "is_valid_subnet: IPv6 /128 valid");
    ok(ppi.is_valid_subnet("192.0.2.0/24 ") == true, "is_valid_subnet: a space after the prefix is tolerated, as before");

    // Matching: an invalid subnet matches nothing, and no prefix needs an out-of-range shift.
    auto v6 = make_ipv6("2001:db8::1234");
    auto v4 = make_ipv4("198.51.100.7");
    ok(ppi.is_in_network((struct sockaddr *)&v6, "::1/256") == false, "is_in_network: ::1/256 does not match an unrelated IPv6 peer");
    ok(ppi.is_in_network((struct sockaddr *)&v4, "198.51.100.7/33") == false, "is_in_network: an IPv4 /33 matches nothing");
    ok(ppi.is_in_network((struct sockaddr *)&v6, "::/0") == true, "is_in_network: ::/0 matches every IPv6 address");
    ok(ppi.is_in_network((struct sockaddr *)&v4, "::/0") == false, "is_in_network: an IPv6 subnet does not match an IPv4 peer");
    ok(ppi.is_in_network((struct sockaddr *)&v6, "0.0.0.0/0") == false, "is_in_network: an IPv4 subnet does not match an IPv6 peer");
    ok(ppi.is_in_network((struct sockaddr *)&v4, "198.51.100.6/31") == true, "is_in_network: /31 includes the second address");
    ok(ppi.is_in_network((struct sockaddr *)&v4, "198.51.100.8/31") == false, "is_in_network: /31 excludes the next pair");
    ok(ppi.is_in_network((struct sockaddr *)&v4, "128.0.0.0/1") == true, "is_in_network: /1 compares only the first bit");
    ok(ppi.is_in_network((struct sockaddr *)&v4, "0.0.0.0/1") == false, "is_in_network: /1 rejects the other half");
    ok(ppi.is_in_network((struct sockaddr *)&v6, "2001:db8::1200/120") == true, "is_in_network: IPv6 /120");
    ok(ppi.is_in_network((struct sockaddr *)&v6, "2001:db8::1300/120") == false, "is_in_network: IPv6 /120 rejects the next block");
}

static void test_valid_subnet_ipv4() {
    ProxyProtocolInfo ppi;
    ok(ppi.is_valid_subnet("192.168.1.0/24") == true, "is_valid_subnet: 192.168.1.0/24 valid");
    ok(ppi.is_valid_subnet("10.0.0.0/8") == true, "is_valid_subnet: 10.0.0.0/8 valid");
    ok(ppi.is_valid_subnet("0.0.0.0/0") == true, "is_valid_subnet: 0.0.0.0/0 valid (any)");
}

static void test_valid_subnet_ipv6() {
    ProxyProtocolInfo ppi;
    ok(ppi.is_valid_subnet("::1/128") == true, "is_valid_subnet: ::1/128 valid");
    ok(ppi.is_valid_subnet("fe80::/10") == true, "is_valid_subnet: fe80::/10 valid");
}

static void test_invalid_subnet() {
    ProxyProtocolInfo ppi;
    ok(ppi.is_valid_subnet("not_an_ip/24") == false, "is_valid_subnet: garbage rejected");
    ok(ppi.is_valid_subnet("192.168.1.0") == false, "is_valid_subnet: missing /prefix rejected");
}

static void test_valid_subnet_list() {
    ProxyProtocolInfo ppi;
    ok(ppi.is_valid_subnet_list("10.0.0.0/8,192.168.1.0/24") == true,
       "is_valid_subnet_list: two subnets valid");
    ok(ppi.is_valid_subnet_list("10.0.0.0/8") == true,
       "is_valid_subnet_list: single subnet valid");
}

// ============================================================
// is_in_network() tests
// ============================================================

static void test_ipv4_in_subnet() {
    ProxyProtocolInfo ppi;
    auto addr = make_ipv4("192.168.1.100");
    ok(ppi.is_in_network((struct sockaddr *)&addr, "192.168.1.0/24") == true,
       "is_in_network: 192.168.1.100 is in 192.168.1.0/24");
}

static void test_ipv4_not_in_subnet() {
    ProxyProtocolInfo ppi;
    auto addr = make_ipv4("10.0.0.1");
    ok(ppi.is_in_network((struct sockaddr *)&addr, "192.168.1.0/24") == false,
       "is_in_network: 10.0.0.1 is NOT in 192.168.1.0/24");
}

static void test_ipv4_any_subnet() {
    ProxyProtocolInfo ppi;
    auto addr = make_ipv4("1.2.3.4");
    ok(ppi.is_in_network((struct sockaddr *)&addr, "0.0.0.0/0") == true,
       "is_in_network: any address matches 0.0.0.0/0");
}

static void test_ipv6_in_subnet() {
    ProxyProtocolInfo ppi;
    auto addr = make_ipv6("fe80::1");
    ok(ppi.is_in_network((struct sockaddr *)&addr, "fe80::/10") == true,
       "is_in_network: fe80::1 is in fe80::/10");
}

static void test_ipv4_host_mask() {
    ProxyProtocolInfo ppi;
    auto addr = make_ipv4("10.0.0.1");
    ok(ppi.is_in_network((struct sockaddr *)&addr, "10.0.0.1/32") == true,
       "is_in_network: exact match with /32");
    ok(ppi.is_in_network((struct sockaddr *)&addr, "10.0.0.2/32") == false,
       "is_in_network: /32 rejects different host");
}

// ============================================================
// is_client_in_any_subnet() — multi-subnet matching
// ============================================================

static void test_client_in_any_subnet() {
    ProxyProtocolInfo ppi;
    auto addr = make_ipv4("192.168.1.50");
    ok(ppi.is_client_in_any_subnet((struct sockaddr *)&addr, "10.0.0.0/8,192.168.1.0/24") == true,
       "is_client_in_any_subnet: matches second subnet");
}

static void test_client_in_no_subnet() {
    ProxyProtocolInfo ppi;
    auto addr = make_ipv4("172.16.0.1");
    ok(ppi.is_client_in_any_subnet((struct sockaddr *)&addr, "10.0.0.0/8,192.168.1.0/24") == false,
       "is_client_in_any_subnet: matches no subnet");
}

int main() {
    plan(35 + 18 + 27);
    test_init_minimal();

    test_parse_valid_tcp4();                  // 1
    test_parse_valid_tcp6();                  // 1
    test_parse_unknown();                     // 3 (GHSA-gw94-85m2-x8v2)
    test_parse_unknown_spoof_payload();       // 4 (GHSA-gw94-85m2-x8v2)
    test_parse_unknown_bogus_token();         // 2 (GHSA-gw94-85m2-x8v2)
    test_parse_tcp4_prefix_match_rejected();  // 2 (GHSA-gw94-85m2-x8v2)
    test_parse_tcp4_valid_source();           // 3
    test_parse_invalid_prefix();              // 1
    test_parse_empty();                       // 1
    test_parse_strict_fields();               // 18
    test_subnet_hardening();                  // 27
    test_valid_subnet_ipv4();                 // 3
    test_valid_subnet_ipv6();                 // 2
    test_invalid_subnet();                    // 2
    test_valid_subnet_list();                 // 2
    test_ipv4_in_subnet();                    // 1
    test_ipv4_not_in_subnet();                // 1
    test_ipv4_any_subnet();                   // 1
    test_ipv6_in_subnet();                    // 1
    test_ipv4_host_mask();                    // 2
    test_client_in_any_subnet();              // 1
    test_client_in_no_subnet();               // 1

    test_cleanup_minimal();
    return exit_status();
}
