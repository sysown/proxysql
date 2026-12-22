#ifndef __CLASS_WORKER_REACTOR_H
#define __CLASS_WORKER_REACTOR_H

/**
 * @file Worker_Reactor.h
 * @brief Per-worker epoll registry for tier-E streams of the epoll engine.
 *
 * The reactor is standalone: it depends only on libc, the STL and the Linux
 * epoll API, so it can be unit-tested with socketpairs. It never logs and
 * never throws; failures surface as return values and counters.
 *
 * See doc/epoll-worker-loop/DESIGN.md, sections 4.0 and 4.
 *
 * Model:
 * - Each registered fd occupies a slot. Slots are recycled through a free
 *   list, so the table is O(fds owned by this worker).
 * - The kernel carries a token per registration in @c epoll_event.data.u64:
 *   @c gen << 32 | @c slot. Every add() assigns the slot a new generation,
 *   so an event that was queued for an earlier registration of the same slot
 *   is rejected by resolve().
 * - The mask is level-triggered. @c want is the mask the consumer wants,
 *   @c kernel the mask the kernel holds. Widening issues an EPOLL_CTL_MOD at
 *   once; narrowing only updates @c want, and filter_event() narrows the
 *   kernel mask the first time an unwanted bit actually fires.
 * - There are no fallbacks: an ADD that fails is reported to the caller,
 *   which keeps the fd in tier P (the ppoll() set).
 */

#ifdef PROXYSQL40
#if defined(__linux__)

#include <cstddef>
#include <cstdint>
#include <vector>

#include <poll.h>
#include <sys/epoll.h>

// The engine stores poll(2) masks and hands them to epoll unchanged.
static_assert(EPOLLIN == POLLIN, "EPOLLIN must equal POLLIN");
static_assert(EPOLLPRI == POLLPRI, "EPOLLPRI must equal POLLPRI");
static_assert(EPOLLOUT == POLLOUT, "EPOLLOUT must equal POLLOUT");
static_assert(EPOLLERR == POLLERR, "EPOLLERR must equal POLLERR");
static_assert(EPOLLHUP == POLLHUP, "EPOLLHUP must equal POLLHUP");
static_assert(EPOLLRDHUP == POLLRDHUP, "EPOLLRDHUP must equal POLLRDHUP");

/**
 * @brief One registration in the reactor.
 *
 * @c want and @c kernel only ever hold bits of Worker_Reactor::MASK_BITS.
 */
struct Reactor_Slot {
	int fd;          ///< Registered fd, -1 when the slot is free.
	void* owner;     ///< Opaque owner (the data stream), nullptr when free.
	uint32_t gen;    ///< Generation of the current (or last) registration; never 0 once used.
	uint32_t want;   ///< Mask the consumer wants (user space).
	uint32_t kernel; ///< Mask currently installed in the kernel.
	bool live;       ///< True while the slot holds a registration.
	bool installed;  ///< True once the kernel holds it (EPOLL_CTL_ADD done).
};

/**
 * @brief Counters exposed for status variables and tests.
 */
struct Worker_Reactor_Counters {
	uint64_t epoll_ctl_calls;      ///< Every ADD, MOD and DEL issued, successful or not.
	uint64_t stale_tokens_dropped; ///< Events rejected by resolve().
	uint64_t add_failures;         ///< ADDs refused by the kernel.
	uint64_t narrows;              ///< Lazy narrowing MODs issued by filter_event().
	uint64_t ctl_errors;           ///< MOD/DEL failures other than the ignored ENOENT/EBADF on DEL.
};

/**
 * @brief Per-worker epoll instance with generation-tagged slots.
 *
 * Not thread-safe: one reactor belongs to one worker thread.
 */
class Worker_Reactor {
public:
	/// Returned by add() when the fd could not be registered.
	static constexpr uint32_t INVALID_SLOT = UINT32_MAX;
	/// Bits the reactor manages. Anything else in a mask is ignored.
	static constexpr uint32_t MASK_BITS =
		EPOLLIN | EPOLLPRI | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP;
	/// Bits the kernel reports whatever the mask, as poll() does.
	static constexpr uint32_t ALWAYS_BITS = EPOLLERR | EPOLLHUP;

	Worker_Reactor();
	~Worker_Reactor();
	Worker_Reactor(const Worker_Reactor&) = delete;
	Worker_Reactor& operator=(const Worker_Reactor&) = delete;

	/**
	 * @brief Create the epoll instance (EPOLL_CLOEXEC).
	 * @return true on success or if already initialized; false if
	 *         epoll_create1() failed (errno is preserved).
	 */
	bool init();

	/**
	 * @brief Whether init() succeeded.
	 * @return true if the epoll instance exists.
	 */
	bool initialized() const { return efd >= 0; }

	/**
	 * @brief The epoll fd, for inclusion in a ppoll() set.
	 * @return The epoll fd, or -1 before init().
	 */
	int epoll_fd() const { return efd; }

	/**
	 * @brief Register @p fd with EPOLL_CTL_ADD, level-triggered.
	 *
	 * The slot gets a new generation, so tokens of any earlier registration
	 * of the same slot become stale.
	 *
	 * @param fd The fd to watch. fd <= 0 is rejected (sentinels and mirror
	 *        streams stay out of both tiers).
	 * @param want Initial mask (poll(2) bits; bits outside MASK_BITS are dropped).
	 * @param owner Opaque owner returned by resolve().
	 * @return The slot, or INVALID_SLOT if the reactor is not initialized,
	 *         the fd is invalid, or the kernel refused the ADD. A kernel
	 *         refusal (ENOSPC, ENOMEM, ...) increments add_failures and
	 *         leaves errno set; the caller keeps the fd in tier P.
	 */
	uint32_t add(int fd, uint32_t want, void* owner);

	/**
	 * @brief First half of add(): take a slot for @p fd without any syscall.
	 *
	 * The slot is live and has its token, but the kernel does not watch the fd until
	 * install(). Until then set_want() only records the mask and remove() costs no
	 * syscall, so a registration dropped before its first wait is free, and the ADD
	 * carries the mask wanted at that wait instead of an earlier guess.
	 *
	 * @param fd As for add().
	 * @param want As for add().
	 * @param owner As for add().
	 * @return The slot, or INVALID_SLOT if the reactor is not initialized or the fd
	 *         is invalid.
	 */
	uint32_t reserve(int fd, uint32_t want, void* owner);

	/**
	 * @brief Second half of add(): EPOLL_CTL_ADD of a reserved slot with its current mask.
	 *
	 * @param slot A slot returned by reserve(). A slot already installed is left alone.
	 * @return true on success. false if the slot is not live or the kernel refused the
	 *         ADD: add_failures is incremented, the slot is freed and errno is set.
	 */
	bool install(uint32_t slot);

	/**
	 * @brief Change the wanted mask of a live slot.
	 *
	 * A slot not installed yet only records @p want. For an installed one, if
	 * @p want has a bit the kernel mask lacks, EPOLL_CTL_MOD installs @p want
	 * immediately. Otherwise only @c want is updated (lazy narrowing);
	 * filter_event() narrows the kernel mask later, and only if an unwanted
	 * event fires.
	 *
	 * @param slot A live slot.
	 * @param want New mask (bits outside MASK_BITS are dropped).
	 * @return false if the slot is not live or the MOD failed (the kernel
	 *         mask is then unchanged); true otherwise.
	 */
	bool set_want(uint32_t slot, uint32_t want);

	/**
	 * @brief Unregister a slot with EPOLL_CTL_DEL and free it.
	 *
	 * ENOENT and EBADF are ignored: the fd may already be closed (the kernel
	 * then dropped the registration itself) or its number reused. The slot
	 * is freed in every case. Unknown or free slots are ignored.
	 *
	 * @param slot The slot to free.
	 */
	void remove(uint32_t slot);

	/**
	 * @brief Free a slot without EPOLL_CTL_DEL.
	 *
	 * For a registration whose fd was already closed (the kernel dropped it)
	 * and whose number may now belong to another registration, which a DEL
	 * would wrongly remove. Unknown or free slots are ignored.
	 *
	 * @param slot The slot to free.
	 */
	void forget(uint32_t slot);

	/**
	 * @brief Transfer a live registration to a new owner (deferred DEL reuse).
	 *
	 * Costs no syscall. The token, and therefore the generation, is
	 * unchanged: the kernel still holds it, and it still names the same
	 * socket, so events already fetched for it belong to the new owner.
	 *
	 * @param slot A live slot.
	 * @param new_owner The owner resolve() returns from now on.
	 * @return false if the slot is not live.
	 */
	bool handover(uint32_t slot, void* new_owner);

	/**
	 * @brief Wait for events (epoll_wait).
	 * @param evs Output array.
	 * @param max Capacity of @p evs (> 0).
	 * @param timeout_ms Timeout in ms; -1 blocks, 0 polls.
	 * @return Number of events, or -1 with errno set (including EINTR).
	 */
	int wait(epoll_event* evs, int max, int timeout_ms);

	/**
	 * @brief Map a token from @c epoll_event.data.u64 to its live slot.
	 *
	 * The returned pointer stays valid until the next add(), which may grow
	 * the slot table. Resolve at the point of use.
	 *
	 * @param token The event's data.u64.
	 * @return The slot, or nullptr (counted in stale_tokens_dropped) if the
	 *         slot is out of range, free, or holds another generation.
	 */
	Reactor_Slot* resolve(uint64_t token);

	/**
	 * @brief Apply lazy narrowing to the events reported for a live slot.
	 *
	 * If @p revents carries bits outside @c want (other than ERR/HUP, which
	 * always pass), the kernel mask is narrowed to @c want with one
	 * EPOLL_CTL_MOD and those bits are stripped. Level-triggering means the
	 * stripped condition is reported again after a later widen.
	 *
	 * @param slot The slot the event resolved to.
	 * @param revents The reported events.
	 * @return @p revents restricted to @c want | ALWAYS_BITS; 0 if the slot
	 *         is not live.
	 */
	uint32_t filter_event(uint32_t slot, uint32_t revents);

	/**
	 * @brief Token currently installed in the kernel for a slot.
	 * @param slot A slot index.
	 * @return gen << 32 | slot (meaningful only while the slot is live).
	 */
	uint64_t token(uint32_t slot) const {
		return make_token(slot < slots.size() ? slots[slot].gen : 0, slot);
	}

	/**
	 * @brief Build a token.
	 * @param gen Generation.
	 * @param slot Slot index.
	 * @return gen << 32 | slot.
	 */
	static uint64_t make_token(uint32_t gen, uint32_t slot) {
		return (static_cast<uint64_t>(gen) << 32) | slot;
	}

	/**
	 * @brief Slot index of a token.
	 * @param token A token.
	 * @return Its low 32 bits.
	 */
	static uint32_t token_slot(uint64_t token) { return static_cast<uint32_t>(token); }

	/**
	 * @brief Generation of a token.
	 * @param token A token.
	 * @return Its high 32 bits.
	 */
	static uint32_t token_gen(uint64_t token) { return static_cast<uint32_t>(token >> 32); }

	/**
	 * @brief Read-only access to a slot, live or free.
	 * @param slot A slot index.
	 * @return The slot, or nullptr if out of range.
	 */
	const Reactor_Slot* slot_at(uint32_t slot) const {
		return slot < slots.size() ? &slots[slot] : nullptr;
	}

	/**
	 * @brief Number of live registrations.
	 * @return Live slot count.
	 */
	size_t live_count() const { return slots.size() - free_slots.size(); }

	/**
	 * @brief Size of the slot table (live and free).
	 * @return Slot table size.
	 */
	size_t slot_capacity() const { return slots.size(); }

	/**
	 * @brief Bytes held by the slot table and free list (memory stats).
	 * @return Allocated bytes.
	 */
	size_t memory_usage() const {
		return slots.capacity() * sizeof(Reactor_Slot) + free_slots.capacity() * sizeof(uint32_t);
	}

	/**
	 * @brief Counters since construction.
	 * @return A reference to the counters.
	 */
	const Worker_Reactor_Counters& counters() const { return stats; }

private:
	/**
	 * @brief Issue epoll_ctl for a slot, installing @p events with the slot's token.
	 * @param op EPOLL_CTL_ADD, EPOLL_CTL_MOD or EPOLL_CTL_DEL.
	 * @param slot_idx The slot.
	 * @param events Mask to install (ignored for DEL).
	 * @return epoll_ctl's return value.
	 */
	int ctl(int op, uint32_t slot_idx, uint32_t events);

	/**
	 * @brief Whether @p slot names a live slot.
	 * @param slot A slot index.
	 * @return true if in range and live.
	 */
	bool is_live(uint32_t slot) const { return slot < slots.size() && slots[slot].live; }

	int efd;
	std::vector<Reactor_Slot> slots;
	std::vector<uint32_t> free_slots;
	Worker_Reactor_Counters stats;
};

#endif /* __linux__ */
#endif /* PROXYSQL40 */

#endif /* __CLASS_WORKER_REACTOR_H */
