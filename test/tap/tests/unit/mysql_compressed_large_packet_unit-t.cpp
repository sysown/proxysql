/**
 * @file mysql_compressed_large_packet_unit-t.cpp
 * @brief A compressed MySQL connection frames an output slab of any size.
 *
 * @details An entry of PSarrayOUT can hold several MySQL packets: a binary
 *   protocol row larger than 16 MiB is queued as one allocation holding all of
 *   its packets. On a compressed connection such an entry is wrapped in
 *   compressed packets, whose header carries the compressed and the
 *   uncompressed length in 3 bytes each, so a compressed packet can describe at
 *   most 16 MiB - 1 bytes.
 *
 *   generate_compressed_packet() split an entry larger than its 10 MiB frame
 *   size in exactly two frames: 5 MiB and the remainder. From about 21 MiB the
 *   remainder no longer fits in 3 bytes; its lengths were truncated and the
 *   client received a corrupt stream.
 *
 *   For zlib and zstd this test queues a 32 MiB + 17 bytes entry followed by a
 *   3 byte entry, drains the stream through a socket pair, and checks that the
 *   compressed packets carry consecutive sequence ids, valid lengths, at most
 *   10 MiB of payload each, and decompress to the queued bytes in order. Also: entries of 16 MiB - 1,
 *   16 MiB and 16 MiB + 1 bytes, and an incompressible 32 MiB entry. A 4 MiB
 *   entry is the control: it took the path that already worked.
 */

#include "tap.h"
#include "test_globals.h"
#include "test_init.h"
#include "proxysql.h"
#include "cpp.h"
#include "MySQL_Data_Stream.h"

#include <algorithm>
#include <cstring>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include <zlib.h>
#include <zstd.h>

static unsigned int read_uint24(const unsigned char* header) {
	return header[0] | (header[1] << 8) | (header[2] << 16);
}

/**
 * @brief Queues 'first_size' bytes and a 3 byte entry on a compressed frontend
 *   stream, sends them, and decodes what the peer receives.
 * @return true when the decoded bytes equal the queued ones.
 */
static bool round_trip(bool zstd, size_t first_size, size_t& decoded, size_t& frames, bool random = false) {
	decoded = 0;
	frames = 0;
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
		diag("socketpair() failed");
		return false;
	}

	std::vector<unsigned char> expected(first_size + 3);
	constexpr size_t mib = 1024 * 1024;
	if (random) {
		// Incompressible bytes: each compressed frame is larger than its input.
		unsigned int seed = 0x12345678U;
		for (size_t i = 0; i < first_size; ++i) {
			seed = seed * 1103515245U + 12345U;
			expected[i] = static_cast<unsigned char>(seed >> 16);
		}
	} else {
		for (size_t offset = 0; offset < first_size; offset += mib) {
			memset(expected.data() + offset, 'A' + (offset / mib) % 26, std::min(mib, first_size - offset));
		}
	}
	memcpy(expected.data() + first_size, "end", 3);

	// The peer is drained by its own thread: a frame larger than the socket
	// buffer is sent in one blocking send() when the stream publishes it as a
	// single span (as builds with the larger output ring do).
	std::vector<unsigned char> wire;
	std::thread reader([&wire, fd = fds[1]]() {
		std::vector<unsigned char> buffer(1 << 16);
		for (;;) {
			const ssize_t n = recv(fd, buffer.data(), buffer.size(), 0);
			if (n <= 0) break;
			wire.insert(wire.end(), buffer.data(), buffer.data() + n);
		}
	});
	bool valid = true;
	{
		MySQL_Data_Stream stream;
		stream.init(MYDS_FRONTEND, nullptr, fds[0]);
		// The frontend stream owns, and deletes, its connection.
		stream.myconn = new MySQL_Connection();
		stream.myconn->options.compression_zstd = zstd;
		stream.myconn->set_status(true, STATUS_MYSQL_CONNECTION_COMPRESSION);

		size_t offset = 0;
		for (const size_t size : {first_size, size_t{3}}) {
			void* slab = l_alloc(size);
			memcpy(slab, expected.data() + offset, size);
			stream.PSarrayOUT->add(slab, size);
			offset += size;
		}

		// Same order as the worker loop: stage the next bytes, then send them.
		// A packet larger than the output buffer is staged over several calls.
		for (;;) {
			stream.array2buffer_full();
			if (!stream.available_data_out()) break;
			const int sent = stream.write_to_net();
			if (sent <= 0) {
				diag("write_to_net() returned %d", sent);
				valid = false;
				break;
			}
		}
	}
	// The stream's destructor closed fds[0]: the reader reaches end of file.
	reader.join();
	close(fds[1]);

	unsigned char sequence = 0;
	for (size_t offset = 0; valid && offset < wire.size();) {
		if (wire.size() - offset < 7) {
			diag("truncated compressed header at byte %zu", offset);
			valid = false;
			break;
		}
		const unsigned char* header = wire.data() + offset;
		const size_t encoded_size = read_uint24(header);
		const size_t advertised = read_uint24(header + 4);
		const size_t frame_size = advertised ? advertised : encoded_size;
		if (header[3] != ++sequence) {
			diag("frame %zu: sequence id %u, expected %u", frames, header[3], sequence);
			valid = false;
			break;
		}
		// One frame carries at most MAX_COMPRESSED_PACKET_SIZE (10 MiB) of payload;
		// its compressed form can be larger when the data is incompressible.
		if (encoded_size > wire.size() - offset - 7 || frame_size > expected.size() - decoded ||
			frame_size > 10 * 1024 * 1024) {
			diag("frame %zu: invalid lengths %zu/%zu", frames, encoded_size, advertised);
			valid = false;
			break;
		}
		const unsigned char* payload = header + 7;
		std::vector<unsigned char> output(frame_size);
		if (!advertised) {
			memcpy(output.data(), payload, encoded_size);
		} else if (zstd) {
			valid = ZSTD_decompress(output.data(), frame_size, payload, encoded_size) == frame_size;
		} else {
			uLongf length = frame_size;
			valid = uncompress(output.data(), &length, payload, encoded_size) == Z_OK && length == frame_size;
		}
		if (!valid) {
			diag("frame %zu does not decompress to its advertised %zu bytes", frames, frame_size);
			break;
		}
		valid = memcmp(output.data(), expected.data() + decoded, frame_size) == 0;
		if (!valid) diag("frame %zu: payload differs from the queued bytes", frames);
		decoded += frame_size;
		offset += 7 + encoded_size;
		frames++;
	}
	return valid && decoded == expected.size();
}

int main() {
	plan(1 + 2 * 6);

	ok(test_init_minimal() == 0, "initialize test globals");
	// The default of mysql-protocol_compression_level.
	mysql_thread___protocol_compression_level = 3;

	constexpr size_t mib = 1024 * 1024;
	for (const bool zstd : {false, true}) {
		const char* codec = zstd ? "zstd" : "zlib";
		size_t decoded = 0;
		size_t frames = 0;
		bool rc = round_trip(zstd, 4 * mib, decoded, frames);
		ok(rc, "%s: a 4 MiB entry round-trips (%zu bytes in %zu frames)", codec, decoded, frames);
		rc = round_trip(zstd, 32 * mib + 17, decoded, frames);
		ok(rc, "%s: a 32 MiB entry round-trips in frames of at most 10 MiB (%zu bytes in %zu frames)",
			codec, decoded, frames);
		// Around the largest length a compressed header can carry.
		for (const size_t size : {16 * mib - 1, 16 * mib, 16 * mib + 1}) {
			rc = round_trip(zstd, size, decoded, frames);
			ok(rc, "%s: a %zu byte entry round-trips (%zu bytes in %zu frames)", codec, size, decoded, frames);
		}
		rc = round_trip(zstd, 32 * mib + 17, decoded, frames, true);
		ok(rc, "%s: a 32 MiB incompressible entry round-trips (%zu bytes in %zu frames)", codec, decoded, frames);
	}

	test_cleanup_minimal();
	return exit_status();
}
