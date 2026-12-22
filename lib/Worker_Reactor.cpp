/**
 * @file Worker_Reactor.cpp
 * @brief Implementation of Worker_Reactor (see include/Worker_Reactor.h).
 */

#include "Worker_Reactor.h"

#ifdef PROXYSQL40
#if defined(__linux__)

#include <cerrno>
#include <unistd.h>

Worker_Reactor::Worker_Reactor() : efd(-1), stats{} {}

Worker_Reactor::~Worker_Reactor() {
	// Closing the epoll instance drops every registration it holds.
	if (efd >= 0) {
		close(efd);
		efd = -1;
	}
}

bool Worker_Reactor::init() {
	if (efd >= 0) {
		return true;
	}
	efd = epoll_create1(EPOLL_CLOEXEC);
	return efd >= 0;
}

int Worker_Reactor::ctl(int op, uint32_t slot_idx, uint32_t events) {
	epoll_event ev {};
	ev.events = events;
	ev.data.u64 = make_token(slots[slot_idx].gen, slot_idx);
	stats.epoll_ctl_calls++;
	return epoll_ctl(efd, op, slots[slot_idx].fd, &ev);
}

uint32_t Worker_Reactor::reserve(int fd, uint32_t want, void* owner) {
	if (efd < 0 || fd <= 0) {
		return INVALID_SLOT;
	}
	uint32_t idx;
	if (!free_slots.empty()) {
		idx = free_slots.back();
		free_slots.pop_back();
	} else {
		if (slots.size() >= INVALID_SLOT) {
			stats.add_failures++;
			errno = ENOSPC;
			return INVALID_SLOT;
		}
		idx = static_cast<uint32_t>(slots.size());
		slots.push_back(Reactor_Slot { -1, nullptr, 0, 0, 0, false, false });
	}
	Reactor_Slot& s = slots[idx];
	// A new generation for every registration; 0 is never used, so a
	// zero-initialized token never matches.
	s.gen++;
	if (s.gen == 0) {
		s.gen = 1;
	}
	s.fd = fd;
	s.owner = owner;
	s.want = want & MASK_BITS;
	s.kernel = 0;
	s.live = true;
	s.installed = false;
	return idx;
}

bool Worker_Reactor::install(uint32_t slot) {
	if (!is_live(slot)) {
		errno = ENOENT;
		return false;
	}
	Reactor_Slot& s = slots[slot];
	if (s.installed) {
		return true;
	}
	if (ctl(EPOLL_CTL_ADD, slot, s.want) != 0) {
		const int saved = errno;
		stats.add_failures++;
		forget(slot);
		errno = saved;
		return false;
	}
	s.kernel = s.want;
	s.installed = true;
	return true;
}

uint32_t Worker_Reactor::add(int fd, uint32_t want, void* owner) {
	const uint32_t slot = reserve(fd, want, owner);
	if (slot == INVALID_SLOT || !install(slot)) {
		return INVALID_SLOT;
	}
	return slot;
}

bool Worker_Reactor::set_want(uint32_t slot, uint32_t want) {
	if (!is_live(slot)) {
		return false;
	}
	Reactor_Slot& s = slots[slot];
	want &= MASK_BITS;
	// ERR/HUP are reported regardless of the mask, so they never need a MOD.
	if (s.installed && (want & ~s.kernel & ~ALWAYS_BITS) != 0) {
		if (ctl(EPOLL_CTL_MOD, slot, want) != 0) {
			stats.ctl_errors++;
			return false;
		}
		s.kernel = want;
	}
	s.want = want;
	return true;
}

void Worker_Reactor::remove(uint32_t slot) {
	if (!is_live(slot)) {
		return;
	}
	if (slots[slot].installed && ctl(EPOLL_CTL_DEL, slot, 0) != 0) {
		// ENOENT: the fd number now names another file. EBADF: already
		// closed, and the kernel dropped the registration with the last
		// reference. Either way nothing is left to remove here.
		if (errno != ENOENT && errno != EBADF) {
			stats.ctl_errors++;
		}
	}
	forget(slot);
}

void Worker_Reactor::forget(uint32_t slot) {
	if (!is_live(slot)) {
		return;
	}
	Reactor_Slot& s = slots[slot];
	s.fd = -1;
	s.owner = nullptr;
	s.want = 0;
	s.kernel = 0;
	s.live = false;
	s.installed = false;
	// s.gen is kept: the next reserve() increments it.
	free_slots.push_back(slot);
}

bool Worker_Reactor::handover(uint32_t slot, void* new_owner) {
	if (!is_live(slot)) {
		return false;
	}
	slots[slot].owner = new_owner;
	return true;
}

int Worker_Reactor::wait(epoll_event* evs, int max, int timeout_ms) {
	if (efd < 0) {
		errno = EBADF;
		return -1;
	}
	return epoll_wait(efd, evs, max, timeout_ms);
}

Reactor_Slot* Worker_Reactor::resolve(uint64_t token) {
	const uint32_t idx = token_slot(token);
	if (idx >= slots.size()) {
		stats.stale_tokens_dropped++;
		return nullptr;
	}
	Reactor_Slot& s = slots[idx];
	if (!s.live || s.gen != token_gen(token)) {
		stats.stale_tokens_dropped++;
		return nullptr;
	}
	return &s;
}

uint32_t Worker_Reactor::filter_event(uint32_t slot, uint32_t revents) {
	if (!is_live(slot)) {
		return 0;
	}
	Reactor_Slot& s = slots[slot];
	const uint32_t pass = s.want | ALWAYS_BITS;
	if ((revents & ~pass) != 0 && s.kernel != s.want) {
		// One MOD narrows the kernel to what is wanted now. If it fails the
		// kernel mask is unchanged and the next unwanted event retries.
		if (ctl(EPOLL_CTL_MOD, slot, s.want) == 0) {
			s.kernel = s.want;
			stats.narrows++;
		} else {
			stats.ctl_errors++;
		}
	}
	return revents & pass;
}

#endif /* __linux__ */
#endif /* PROXYSQL40 */
