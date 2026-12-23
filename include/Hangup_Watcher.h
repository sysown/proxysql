#ifndef __CLASS_HANGUP_WATCHER_H
#define __CLASS_HANGUP_WATCHER_H

#include <climits>
#include <vector>
#include <unistd.h>

#if defined(__linux__)
#include <sys/epoll.h>
#elif defined(__FreeBSD__) || defined(__APPLE__)
#include <sys/types.h>
#include <sys/event.h>
#include <sys/time.h>
#endif

/**
 * @brief Watches sockets for a hang-up only, through one descriptor poll() can wait on.
 *
 * A worker keeps the client sockets of its queued sessions out of its poll() set, so a pass does
 * not walk hundreds of sockets that are only waiting for a backend connection. This watcher still
 * sees one of those clients go away: its descriptor becomes readable when a watched socket is
 * closed or reset by the peer, and never for data.
 *
 * Linux: an epoll set, EPOLLRDHUP edge-triggered (EPOLLHUP and EPOLLERR are always reported).
 * FreeBSD and macOS: a kqueue, EVFILT_READ with a low-water mark no read can reach, so it fires
 * only at end of file or on an error, edge-triggered with EV_CLEAR.
 * Elsewhere fd() is -1 and watch() fails: the caller keeps the socket in its poll() set instead.
 *
 * A socket stays watched until unwatch() or until it is closed; closing removes it on both systems.
 */
class Hangup_Watcher {
public:
	Hangup_Watcher() {
#if defined(__linux__)
		wfd = epoll_create1(EPOLL_CLOEXEC);
#elif defined(__FreeBSD__) || defined(__APPLE__)
		wfd = kqueue();
#endif
	}
	~Hangup_Watcher() { if (wfd >= 0) close(wfd); }
	Hangup_Watcher(const Hangup_Watcher&) = delete;
	Hangup_Watcher& operator=(const Hangup_Watcher&) = delete;

	/** @brief The descriptor to poll for POLLIN, or -1 when this system has no watcher. */
	int fd() const { return wfd; }

	/** @brief Starts watching @p sock for a hang-up. False when it cannot: poll the socket instead. */
	bool watch(int sock) {
		if (wfd < 0 || sock < 0) return false;
#if defined(__linux__)
		epoll_event ev {};
		ev.events = EPOLLRDHUP | EPOLLET;
		ev.data.fd = sock;
		return epoll_ctl(wfd, EPOLL_CTL_ADD, sock, &ev) == 0;
#elif defined(__FreeBSD__) || defined(__APPLE__)
		struct kevent ev;
		EV_SET(&ev, sock, EVFILT_READ, EV_ADD | EV_CLEAR, NOTE_LOWAT, INT_MAX, nullptr);
		return kevent(wfd, &ev, 1, nullptr, 0, nullptr) == 0;
#else
		return false;
#endif
	}

	/** @brief Stops watching @p sock, before it is handed to another thread. */
	void unwatch(int sock) {
		if (wfd < 0 || sock < 0) return;
#if defined(__linux__)
		epoll_ctl(wfd, EPOLL_CTL_DEL, sock, nullptr);
#elif defined(__FreeBSD__) || defined(__APPLE__)
		struct kevent ev;
		EV_SET(&ev, sock, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
		kevent(wfd, &ev, 1, nullptr, 0, nullptr);
#endif
	}

	/** @brief Appends to @p out the watched sockets that hung up since the last call. Never blocks. */
	void collect(std::vector<int>& out) {
		if (wfd < 0) return;
#if defined(__linux__)
		epoll_event evs[64];
		int n;
		while ((n = epoll_wait(wfd, evs, 64, 0)) > 0) {
			for (int i = 0; i < n; i++) out.push_back(evs[i].data.fd);
			if (n < 64) break;
		}
#elif defined(__FreeBSD__) || defined(__APPLE__)
		struct kevent evs[64];
		const struct timespec zero {0, 0};
		int n;
		while ((n = kevent(wfd, nullptr, 0, evs, 64, &zero)) > 0) {
			for (int i = 0; i < n; i++) {
				if (!(evs[i].flags & EV_ERROR)) out.push_back(static_cast<int>(evs[i].ident));
			}
			if (n < 64) break;
		}
#endif
	}

private:
	int wfd = -1;
};

#endif // __CLASS_HANGUP_WATCHER_H
