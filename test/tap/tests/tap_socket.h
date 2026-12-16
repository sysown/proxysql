#pragma once

#include <cerrno>
#include <chrono>
#include <cstddef>
#include <poll.h>
#include <sys/socket.h>

// Connector/C can leave even a synchronous connection nonblocking. Use per-call
// flags so raw TAP I/O also respects deadlines on a blocking connector socket.
// The timeout bounds inactivity, not the whole transfer: it restarts whenever
// bytes move, so a large transfer to a slow peer is not cut off while it progresses.
namespace tap_socket {
using Clock = std::chrono::steady_clock;

template<class Operation>
inline ssize_t transfer(int fd, short event, size_t size, int timeout_ms, bool exact, Operation op) {
	const auto timeout = std::chrono::milliseconds(timeout_ms);
	auto deadline = Clock::now() + timeout;
	size_t done = 0;
	while (done < size) {
		const auto left = deadline - Clock::now();
		if (left <= Clock::duration::zero()) {
			errno = ETIMEDOUT;
			return -1;
		}
		const ssize_t n = op(done, size - done);
		if (n > 0) {
			done += n;
			deadline = Clock::now() + timeout;
			if (!exact) break;
			continue;
		}
		if (n == 0) {
			if (!exact) return 0; // EOF
			errno = event == POLLIN ? ECONNRESET : EPIPE;
			return -1;
		}
		if (errno == EINTR) continue;
		if (errno != EAGAIN && errno != EWOULDBLOCK) return -1;

		pollfd pfd { fd, event, 0 };
		const int ms = std::chrono::ceil<std::chrono::milliseconds>(left).count();
		const int rc = poll(&pfd, 1, ms);
		if (rc < 0 && errno != EINTR) return -1;
		// Retry the syscall even on HUP: the peer may have sent a final reply.
	}
	return done;
}

inline bool send_all(int fd, const void* src, size_t len, int timeout_ms = 20000) {
	return transfer(fd, POLLOUT, len, timeout_ms, true, [&](size_t off, size_t n) {
		return send(fd, static_cast<const char*>(src) + off, n, MSG_DONTWAIT | MSG_NOSIGNAL);
	}) >= 0;
}

inline ssize_t receive(int fd, void* dst, size_t len, int timeout_ms, bool exact) {
	return transfer(fd, POLLIN, len, timeout_ms, exact, [&](size_t off, size_t n) {
		return recv(fd, static_cast<char*>(dst) + off, n, MSG_DONTWAIT);
	});
}

inline bool recv_all(int fd, void* dst, size_t len, int timeout_ms = 20000) {
	return receive(fd, dst, len, timeout_ms, true) >= 0;
}

inline ssize_t recv_some(int fd, void* dst, size_t len, int timeout_ms) {
	return receive(fd, dst, len, timeout_ms, false);
}
} // namespace tap_socket
