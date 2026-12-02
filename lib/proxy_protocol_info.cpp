#include "proxy_protocol_info.h"
#include <stdlib.h>
#include <stdio.h>
#include <assert.h>
#include <iostream>
#include <vector>
#ifdef __FreeBSD__
#include <sys/socket.h>
#endif

static bool DEBUG_ProxyProtocolInfo = false;


namespace {

/**
 * @brief Reads an address literal of @p family at @p p, up to the next space.
 * @param p Advanced past the address on success.
 * @param out Receives the address text, NUL terminated.
 * @return false if the token is empty, does not fit an address literal, contains a NUL byte,
 *   or is not a valid address of @p family.
 */
bool parse_address_field(const char*& p, const char* end, int family, char* out, size_t out_size) {
	const char* start = p;
	while (p < end && *p != ' ' && *p != '\r' && *p != '\n') p++;
	const size_t len = static_cast<size_t>(p - start);
	if (len == 0 || len >= out_size || len > INET6_ADDRSTRLEN) return false;
	// inet_pton() stops at a NUL: "192.0.2.10\0junk" would pass as 192.0.2.10.
	if (memchr(start, '\0', len) != nullptr) return false;
	memcpy(out, start, len);
	out[len] = '\0';
	unsigned char bin[sizeof(struct in6_addr)];
	return inet_pton(family, out, bin) == 1;
}

/**
 * @brief Reads a decimal TCP port (0-65535) at @p p: digits only, at most five, and, as the
 *   PROXY protocol specifies, no leading zero ("0" itself is valid).
 */
bool parse_port_field(const char*& p, const char* end, uint16_t& port) {
	unsigned int value = 0;
	int digits = 0;
	if (end - p >= 2 && p[0] == '0' && p[1] >= '0' && p[1] <= '9') return false;
	while (p < end && *p >= '0' && *p <= '9') {
		if (++digits > 5) return false;
		value = value * 10 + static_cast<unsigned int>(*p - '0');
		p++;
	}
	if (digits == 0 || value > 65535) return false;
	port = static_cast<uint16_t>(value);
	return true;
}

/**
 * @brief Parses one "address/prefix" subnet.
 *
 * Every length is bounded before anything is copied, and the prefix is a decimal number
 * within the range of the address family: 0-32 for IPv4, 0-128 for IPv6. The previous
 * sscanf("%[^/]/%hhu") copied the address into a 46-byte buffer without a limit, let a
 * prefix such as 256 wrap to 0 (trusting every address), and accepted IPv4 prefixes above
 * 32, for which the mask was then computed with an out-of-range shift.
 *
 * Spaces and tabs around the prefix are tolerated, as before; anything else after it is not.
 *
 * @param subnet The token, NUL terminated.
 * @param family Set to AF_INET or AF_INET6.
 * @param addr Receives the address bytes: 4 for IPv4, 16 for IPv6.
 * @param prefix Set to the prefix length.
 */
bool parse_subnet(const char* subnet, int& family, unsigned char addr[16], unsigned int& prefix) {
	if (subnet == nullptr) return false;
	const char* slash = strchr(subnet, '/');
	if (slash == nullptr) return false;
	const size_t addr_len = static_cast<size_t>(slash - subnet);
	char addr_str[INET6_ADDRSTRLEN + 1];
	if (addr_len == 0 || addr_len > INET6_ADDRSTRLEN) return false;
	memcpy(addr_str, subnet, addr_len);
	addr_str[addr_len] = '\0';

	const char* p = slash + 1;
	while (*p == ' ' || *p == '\t') p++;
	unsigned int value = 0;
	int digits = 0;
	while (*p >= '0' && *p <= '9') {
		if (++digits > 3) return false;
		value = value * 10 + static_cast<unsigned int>(*p - '0');
		p++;
	}
	while (*p == ' ' || *p == '\t') p++;
	if (digits == 0 || *p != '\0') return false;

	family = strchr(addr_str, ':') != nullptr ? AF_INET6 : AF_INET;
	if (value > (family == AF_INET ? 32u : 128u)) return false;
	memset(addr, 0, 16);
	if (inet_pton(family, addr_str, addr) != 1) return false;
	prefix = value;
	return true;
}

} // namespace

// Function to parse the PROXY protocol header
bool ProxyProtocolInfo::parseProxyProtocolHeader(const char* packet, size_t packet_length) {
	// GHSA-gw94-85m2-x8v2: defensively clear the UNKNOWN signal at the
	// start of every parse. The default constructor zero-inits it, but
	// callers may reuse a ProxyProtocolInfo instance and a stale `true`
	// would cause the caller to take the UNKNOWN branch on a later
	// malformed parse, suppressing the legitimate warning and creating
	// an empty PROXY_info.
	header_was_unknown = false;

	// Check for minimum header length (including CRLF)
	if (packet_length < 15) {
		return false; // Not a valid PROXY protocol header
	}

	// Copy the header into a NUL-terminated buffer before using C string parsers.
	std::vector<char> temp_buffer(packet_length + 1);

	// Copy the packet data
	memcpy(temp_buffer.data(), packet, packet_length);
	temp_buffer[packet_length] = '\0'; // Null-terminate the buffer


	// Verify the PROXY protocol signature
	if (memcmp(temp_buffer.data(), "PROXY", 5) != 0) {
		return false; // Not a valid PROXY protocol header
	}

	// Check for the space after "PROXY"
	if (temp_buffer[5] != ' ') {
		return false; // Invalid header format
	}

	// Check for the protocol type. The HAProxy PROXY-protocol v1 spec
	// distinguishes two cases here:
	//   - "TCP4" / "TCP6": the proxy knows the L3 endpoints and the
	//     remainder of the line carries them. A single space MUST follow
	//     the protocol token before the source address.
	//   - "UNKNOWN": the proxy does NOT know the client identity, and
	//     the receiver MUST ignore any address fields that follow. The
	//     token may be followed immediately by CRLF, or by a space and
	//     trailing fields the receiver must discard.
	//
	// GHSA-gw94-85m2-x8v2: previously this branch OR'd UNKNOWN into the
	// same sscanf as TCP4/TCP6, which let a TCP peer write
	// "PROXY UNKNOWN <forged-ip> <addr> <port> <port>\r\n" and have the
	// forged source address propagate into addr.addr / client_addr rules
	// / event_log. The same code path also accepted "TCP4xyz ..." as
	// TCP4 because the 4-byte memcmp was a prefix match with no
	// delimiter check.
	const char* protocol = temp_buffer.data() + 6;
	const size_t protocol_offset = 6;

	if (memcmp(protocol, "UNKNOWN", 7) == 0) {
		// The byte after "UNKNOWN" must be either ' ' (with trailing
		// fields we must ignore) or '\r' (the line ends here). Anything
		// else is a bogus token like "UNKNOWNFOO" and we reject it.
		if (packet_length <= protocol_offset + 7) {
			return false;
		}
		const char next = protocol[7];
		if (next != ' ' && next != '\r') {
			return false;
		}
		// Valid PP1 UNKNOWN frame. Signal to the caller that we saw a
		// well-formed header but addresses must be ignored per spec.
		// Returning false ensures the caller does NOT override addr.addr
		// with parsed values; the header_was_unknown flag lets the
		// caller log/track that this was an intentional skip rather
		// than a malformed frame.
		header_was_unknown = true;
		return false;
	}

	// TCP4 / TCP6 must be followed by a single space delimiter — not by
	// arbitrary garbage. We need at least one byte beyond the 4-byte
	// protocol token to read that delimiter.
	if (packet_length <= protocol_offset + 4) {
		return false;
	}
	const bool is_tcp4 = (memcmp(protocol, "TCP4", 4) == 0 && protocol[4] == ' ');
	const bool is_tcp6 = (memcmp(protocol, "TCP6", 4) == 0 && protocol[4] == ' ');
	if (!is_tcp4 && !is_tcp6) {
		return false;
	}

	// The rest of the line is "<src> <dst> <sport> <dport>\r\n", fields separated by exactly
	// one space (HAProxy PROXY protocol v1). Each field is checked: the addresses must be
	// literals of the announced family and the ports decimal numbers up to 65535. sscanf()
	// was used here before: it accepted any token as an address (so "not-an-ip" became the
	// client address), wrapped out-of-range ports, and ignored anything after the last field.
	const int family = is_tcp4 ? AF_INET : AF_INET6;
	const char* p = protocol + 5;
	const char* const end = temp_buffer.data() + packet_length;
	char src[INET6_ADDRSTRLEN + 1];
	char dst[INET6_ADDRSTRLEN + 1];
	uint16_t sport = 0;
	uint16_t dport = 0;
	if (!parse_address_field(p, end, family, src, sizeof(src)) || p >= end || *p != ' ') return false;
	p++;
	if (!parse_address_field(p, end, family, dst, sizeof(dst)) || p >= end || *p != ' ') return false;
	p++;
	if (!parse_port_field(p, end, sport) || p >= end || *p != ' ') return false;
	p++;
	if (!parse_port_field(p, end, dport)) return false;
	if (end - p < 2 || p[0] != '\r' || p[1] != '\n') return false;

	snprintf(source_address, sizeof(source_address), "%s", src);
	snprintf(destination_address, sizeof(destination_address), "%s", dst);
	source_port = sport;
	destination_port = dport;
	return true;
}

/**
 * Checks if a client address is within a specified subnet.
 *
 * @param client_addr Pointer to the client's sockaddr structure (either sockaddr_in or sockaddr_in6).
 * @param subnet_mask The subnet in CIDR notation (e.g., "192.168.1.0/24" for IPv4 or "2001:db8::/32" for IPv6).
 * @return True if the client address is within the specified subnet, otherwise false.
 */
bool ProxyProtocolInfo::is_in_network(const struct sockaddr* client_addr, const std::string& subnet_mask) {
	if (client_addr == nullptr) return false;
	int family = 0;
	unsigned char subnet[16];
	unsigned int prefix = 0;
	// A subnet that does not parse matches nothing: the list is validated when the variable
	// is set, so this only guards against a caller that skipped is_valid_subnet_list().
	if (!parse_subnet(subnet_mask.c_str(), family, subnet, prefix)) return false;
	// The subnet must be of the client's address family, as before.
	if (client_addr->sa_family != family) return false;

	const unsigned char* client = nullptr;
	if (family == AF_INET) {
		client = reinterpret_cast<const unsigned char*>(&(reinterpret_cast<const struct sockaddr_in*>(client_addr))->sin_addr);
	} else {
		client = reinterpret_cast<const unsigned char*>(&(reinterpret_cast<const struct sockaddr_in6*>(client_addr))->sin6_addr);
	}

	// Compare the first 'prefix' bits, most significant first. A prefix of 0 compares
	// nothing and matches every address of the family.
	const unsigned int full_bytes = prefix / 8;
	const unsigned int remaining_bits = prefix % 8;
	if (full_bytes > 0 && memcmp(subnet, client, full_bytes) != 0) return false;
	if (remaining_bits > 0) {
		const unsigned char mask = static_cast<unsigned char>(0xFF << (8 - remaining_bits));
		if ((subnet[full_bytes] & mask) != (client[full_bytes] & mask)) return false;
	}
	return true;
}

bool ProxyProtocolInfo::is_client_in_any_subnet(const struct sockaddr* client_addr, const char* subnet_list) {
	// Create a copy of the subnet list to avoid modifying the original string
	std::string subnet_list_copy(subnet_list);

	char* saveptr = nullptr;
	char* token = strtok_r(&subnet_list_copy[0], ",", &saveptr); // Get the first subnet
	while (token != NULL) {
		if (DEBUG_ProxyProtocolInfo==true)
			std::cout << "Checking subnet: " << token << std::endl;
		if (is_in_network(client_addr, token)) {
			if (DEBUG_ProxyProtocolInfo==true)
				std::cout << "Client is in subnet: " << token << std::endl;
			return true; // Client is in at least one subnet
		}
		token = strtok_r(nullptr, ",", &saveptr); // Get the next subnet
	}
	return false; // Client is not in any of the subnets
}

#ifdef DEBUG

// Helper function to create an IPv4 sockaddr structure
sockaddr_in ProxyProtocolInfo::create_ipv4_addr(const std::string& ip) {
	sockaddr_in addr;
	addr.sin_family = AF_INET;
	inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);
	return addr;
}

// Helper function to create an IPv6 sockaddr structure
sockaddr_in6 ProxyProtocolInfo::create_ipv6_addr(const std::string& ip) {
	sockaddr_in6 addr;
	addr.sin6_family = AF_INET6;
	inet_pton(AF_INET6, ip.c_str(), &addr.sin6_addr);
	return addr;
}

// Test cases for the is_in_network function
#ifdef DEBUG
void ProxyProtocolInfo::run_tests() {
#endif
	// IPv4 Tests
	{
		sockaddr_in client_addr = create_ipv4_addr("192.168.1.10");
		assert(is_in_network((sockaddr*)&client_addr, "192.168.1.0/24") == true);
		assert(is_in_network((sockaddr*)&client_addr, "192.168.1.0/25") == true);
		assert(is_in_network((sockaddr*)&client_addr, "192.168.1.0/26") == true);
		assert(is_in_network((sockaddr*)&client_addr, "192.168.2.0/24") == false);
		assert(is_in_network((sockaddr*)&client_addr, "192.168.0.0/16") == true);
		assert(is_in_network((sockaddr*)&client_addr, "192.168.1.10/32") == true);
		assert(is_in_network((sockaddr*)&client_addr, "192.168.1.11/32") == false);
	}

	// IPv6 Tests
	{
		sockaddr_in6 client_addr = create_ipv6_addr("2001:db8::1");
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8::/32") == true);
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8::/48") == true);
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8::/64") == true);
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8:0:1::/64") == false);
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8::1/128") == true);
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8::2/128") == false);
	}
	{
		sockaddr_in6 client_addr = create_ipv6_addr("2001:db8:0:1::1");
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8:0:1::/64") == true);
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8::/32") == true);
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8:0:2::/64") == false);
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8::1/128") == false);
		assert(is_in_network((sockaddr*)&client_addr, "2001:db8:0:1::1/128") == true);
	}
	{
		struct sockaddr_in client_addr = create_ipv4_addr("172.16.14.1");
		assert(is_client_in_any_subnet((sockaddr*)&client_addr, "172.16.0.0/16,192.168.1.0/24") == true);
		assert(is_client_in_any_subnet((sockaddr*)&client_addr, "172.17.0.0/16,192.168.1.0/24") == false);
		assert(is_client_in_any_subnet((sockaddr*)&client_addr, "2001:db8:0:1::/64,172.16.0.0/16,192.168.1.0/24") == true);
		assert(is_client_in_any_subnet((sockaddr*)&client_addr, "2001:db8:0:1::/64,172.17.0.0/16,192.168.1.0/24") == false);
	}
	{
		sockaddr_in6 client_addr = create_ipv6_addr("2001:db8:0:1::1");
		assert(is_client_in_any_subnet((sockaddr*)&client_addr, "2001:db8:0:1::/64,2001:db8:0:2::/64") == true);
		assert(is_client_in_any_subnet((sockaddr*)&client_addr, "2001:db8:0:2::/64,2001:db8:0:1::/64") == true);
		assert(is_client_in_any_subnet((sockaddr*)&client_addr, "2001:db8:0:1::/64,172.16.0.0/16") == true);
		assert(is_client_in_any_subnet((sockaddr*)&client_addr, "172.16.0.0/16,2001:db8:0:1::/64") == true);
		assert(is_client_in_any_subnet((sockaddr*)&client_addr, "2001:db8:0:2::/64,172.16.0.0/16") == false);
		assert(is_client_in_any_subnet((sockaddr*)&client_addr, "172.16.0.0/16,2001:db8:0:2::/64") == false);
	}
	{
		const char* subnet_list1 = "192.168.1.0/24,10.0.0.0/8,2001:0:200::/32";
		const char* subnet_list2 = "192.168.1.0/24,10.0.0.0/not_a_mask,2001:0:200::/32";
		const char* subnet_list3 = "192.168.1.0/24,invalid_ipv4,2001:0:200::/32";
		const char* subnet_list4 = "";

		assert(is_valid_subnet_list(subnet_list1) == true);
		assert(is_valid_subnet_list(subnet_list2) == false);
		assert(is_valid_subnet_list(subnet_list3) == false);
		assert(is_valid_subnet_list(subnet_list4) == false);
	}
}

#endif // DEBUG

bool ProxyProtocolInfo::is_valid_subnet_list(const char* subnet_list) {
	// Check if the string is empty
	if (subnet_list == nullptr || *subnet_list == '\0') {
		return false; // Empty string is not a valid subnet list
	}

	// Create a copy of the string to avoid modifying the original
	std::string subnet_list_copy(subnet_list);

	// Tokenize the string using ',' as the delimiter
	char* saveptr = nullptr;
	char* token = strtok_r(&subnet_list_copy[0], ",", &saveptr);
	while (token != NULL) {
		// Check if the token is a valid subnet
		if (!is_valid_subnet(token)) {
			return false; // Invalid subnet found
		}
		token = strtok_r(nullptr, ",", &saveptr); // Get the next token
	}

	return true; // All subnets are valid
}


// Helper function to verify a single subnet
bool ProxyProtocolInfo::is_valid_subnet(const char* subnet) {
	int family = 0;
	unsigned char addr[16];
	unsigned int prefix = 0;
	return parse_subnet(subnet, family, addr, prefix);
}
