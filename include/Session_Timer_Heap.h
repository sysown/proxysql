#ifndef __CLASS_SESSION_TIMER_HEAP_H
#define __CLASS_SESSION_TIMER_HEAP_H

/**
 * @file Session_Timer_Heap.h
 * @brief Intrusive indexed binary min-heap of session deadlines.
 *
 * Each element stores its own position in the heap (@c int32_t, -1 when
 * absent) and its key (@c uint64_t, a deadline in µs). That makes update and
 * remove O(log n) and top O(1), with no allocation per element.
 *
 * update_if_earlier() implements the lazy re-keying of
 * doc/epoll-worker-loop/DESIGN.md §7: a later deadline leaves the earlier key
 * in place; when it fires, the caller re-checks and re-keys.
 *
 * Header-only and standalone (STL only).
 */

#ifdef PROXYSQL40

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

/**
 * @brief Default accessor: the element has members @c heap_idx and @c heap_key.
 * @tparam T Element type.
 */
template <typename T>
struct Session_Timer_Default_Access {
	/**
	 * @brief Position of @p e in the heap.
	 * @param e Element.
	 * @return Reference to its index (-1 when not in a heap).
	 */
	static int32_t& idx(T& e) { return e.heap_idx; }
	/**
	 * @brief Key of @p e.
	 * @param e Element.
	 * @return Reference to its key.
	 */
	static uint64_t& key(T& e) { return e.heap_key; }
};

/**
 * @brief Intrusive indexed binary min-heap.
 *
 * Elements must start with index NOT_IN_HEAP (-1). An element may belong to
 * at most one heap at a time. Equal keys are allowed; their order is
 * unspecified. Not thread-safe.
 *
 * @tparam T Element type.
 * @tparam Access Policy with static @c idx(T&) -> int32_t& and
 *         @c key(T&) -> uint64_t&.
 */
template <typename T, typename Access = Session_Timer_Default_Access<T>>
class Session_Timer_Heap {
public:
	/// Index of an element that is not in a heap.
	static constexpr int32_t NOT_IN_HEAP = -1;

	Session_Timer_Heap() = default;
	Session_Timer_Heap(const Session_Timer_Heap&) = delete;
	Session_Timer_Heap& operator=(const Session_Timer_Heap&) = delete;

	/**
	 * @brief Detach every element (their index becomes NOT_IN_HEAP).
	 */
	~Session_Timer_Heap() { clear(); }

	/**
	 * @brief Whether @p e is in this heap.
	 * @param e Element.
	 * @return true if its index points back at it.
	 */
	bool contains(T& e) const {
		const int32_t i = Access::idx(e);
		return i >= 0 && static_cast<size_t>(i) < heap.size() && heap[i] == &e;
	}

	/**
	 * @brief Insert @p e with @p key, or re-key it if already present.
	 * @param e Element.
	 * @param key New key.
	 */
	void push(T& e, uint64_t key) { update(e, key); }

	/**
	 * @brief Set the key of @p e (inserting it if absent) and restore order.
	 * @param e Element.
	 * @param key New key.
	 */
	void update(T& e, uint64_t key) {
		if (!contains(e)) {
			Access::key(e) = key;
			Access::idx(e) = static_cast<int32_t>(heap.size());
			heap.push_back(&e);
			sift_up(heap.size() - 1);
			return;
		}
		const uint64_t old = Access::key(e);
		Access::key(e) = key;
		const size_t i = static_cast<size_t>(Access::idx(e));
		if (key < old) {
			sift_up(i);
		} else if (key > old) {
			sift_down(i);
		}
	}

	/**
	 * @brief Lazy re-keying: insert if absent, re-key only if earlier.
	 * @param e Element.
	 * @param key Candidate key.
	 * @return true if @p e was inserted or moved; false if its current key is
	 *         already earlier or equal (left unchanged).
	 */
	bool update_if_earlier(T& e, uint64_t key) {
		if (contains(e) && Access::key(e) <= key) {
			return false;
		}
		update(e, key);
		return true;
	}

	/**
	 * @brief Remove @p e if present.
	 * @param e Element.
	 * @return true if it was in the heap.
	 */
	bool remove(T& e) {
		if (!contains(e)) {
			return false;
		}
		const size_t i = static_cast<size_t>(Access::idx(e));
		const size_t last = heap.size() - 1;
		if (i != last) {
			place(i, heap[last]);
			heap.pop_back();
			// The moved element may belong above or below position i.
			sift_down(sift_up(i));
		} else {
			heap.pop_back();
		}
		Access::idx(e) = NOT_IN_HEAP;
		return true;
	}

	/**
	 * @brief Element with the smallest key.
	 * @return It, or nullptr if empty.
	 */
	T* top() const { return heap.empty() ? nullptr : heap[0]; }

	/**
	 * @brief Smallest key.
	 * @return It, or UINT64_MAX if empty.
	 */
	uint64_t top_key() const { return heap.empty() ? UINT64_MAX : Access::key(*heap[0]); }

	/**
	 * @brief Remove and return the element with the smallest key.
	 * @return It, or nullptr if empty.
	 */
	T* pop() {
		T* t = top();
		if (t != nullptr) {
			remove(*t);
		}
		return t;
	}

	/**
	 * @brief Number of elements.
	 * @return Size.
	 */
	size_t size() const { return heap.size(); }

	/**
	 * @brief Whether the heap is empty.
	 * @return true if empty.
	 */
	bool empty() const { return heap.empty(); }

	/**
	 * @brief Detach every element.
	 */
	void clear() {
		for (T* e : heap) {
			Access::idx(*e) = NOT_IN_HEAP;
		}
		heap.clear();
	}

	/**
	 * @brief Bytes held by the heap array (memory stats).
	 * @return Allocated bytes.
	 */
	size_t memory_usage() const { return heap.capacity() * sizeof(T*); }

	/**
	 * @brief Check the heap order and every stored index (tests, DEBUG verifiers).
	 * @return true if consistent. O(n).
	 */
	bool verify() const {
		for (size_t i = 0; i < heap.size(); i++) {
			if (Access::idx(*heap[i]) != static_cast<int32_t>(i)) {
				return false;
			}
			if (i > 0 && Access::key(*heap[(i - 1) / 2]) > Access::key(*heap[i])) {
				return false;
			}
		}
		return true;
	}

private:
	/**
	 * @brief Store @p e at position @p i and update its index.
	 * @param i Position.
	 * @param e Element pointer.
	 */
	void place(size_t i, T* e) {
		heap[i] = e;
		Access::idx(*e) = static_cast<int32_t>(i);
	}

	/**
	 * @brief Move the element at @p i up while it is smaller than its parent.
	 * @param i Position.
	 * @return Its final position.
	 */
	size_t sift_up(size_t i) {
		T* e = heap[i];
		const uint64_t k = Access::key(*e);
		while (i > 0) {
			const size_t parent = (i - 1) / 2;
			if (Access::key(*heap[parent]) <= k) {
				break;
			}
			place(i, heap[parent]);
			i = parent;
		}
		place(i, e);
		return i;
	}

	/**
	 * @brief Move the element at @p i down while a child is smaller.
	 * @param i Position.
	 * @return Its final position.
	 */
	size_t sift_down(size_t i) {
		const size_t n = heap.size();
		T* e = heap[i];
		const uint64_t k = Access::key(*e);
		for (;;) {
			size_t child = 2 * i + 1;
			if (child >= n) {
				break;
			}
			if (child + 1 < n && Access::key(*heap[child + 1]) < Access::key(*heap[child])) {
				child++;
			}
			if (Access::key(*heap[child]) >= k) {
				break;
			}
			place(i, heap[child]);
			i = child;
		}
		place(i, e);
		return i;
	}

	std::vector<T*> heap;
};

#endif /* PROXYSQL40 */

#endif /* __CLASS_SESSION_TIMER_HEAP_H */
