#ifndef __CLASS_INTRUSIVE_LIST_H
#define __CLASS_INTRUSIVE_LIST_H

/**
 * @file Intrusive_List.h
 * @brief Intrusive doubly linked list with O(1) insert and remove.
 *
 * The element embeds an Intrusive_Link<T> and the list finds it through a
 * member pointer, so linking and unlinking never allocate. Each link records
 * the list that owns it: remove() of an element that is not linked, or that
 * is linked into another list, is a no-op.
 *
 * Lifetimes: an element must leave its lists before it is destroyed, since the
 * list would keep pointing at it. A list may be destroyed while it still has
 * elements: its destructor unlinks them, so none is left pointing into it.
 *
 * Iterate with pop_front() (`while (T* e = list.pop_front()) ...`). Any other
 * element may then be removed from the list, or added to it, while the loop
 * runs. Removing the next element of a manual walk is not safe.
 *
 * Header-only and standalone. Not thread-safe.
 */

#ifdef PROXYSQL40

#include <cstddef>

/**
 * @brief Link embedded in a list element.
 * @tparam T Element type.
 */
template <typename T>
struct Intrusive_Link {
	Intrusive_Link() = default;
	/// Not copyable: a copy would claim the neighbours and the list of an element it is not.
	/// An element that embeds a link is therefore not copyable either.
	Intrusive_Link(const Intrusive_Link&) = delete;
	Intrusive_Link& operator=(const Intrusive_Link&) = delete;

	T* prev = nullptr;          ///< Previous element, nullptr at the head.
	T* next = nullptr;          ///< Next element, nullptr at the tail.
	const void* owner = nullptr; ///< List the element is in, nullptr when unlinked.

	/**
	 * @brief Whether the element is in some list.
	 * @return true if linked.
	 */
	bool linked() const { return owner != nullptr; }
};

/**
 * @brief Intrusive doubly linked list.
 * @tparam T Element type.
 * @tparam Link Member pointer to the element's Intrusive_Link<T>.
 */
template <typename T, Intrusive_Link<T> T::*Link>
class Intrusive_List {
public:
	Intrusive_List() = default;
	Intrusive_List(const Intrusive_List&) = delete;
	Intrusive_List& operator=(const Intrusive_List&) = delete;

	/**
	 * @brief Unlink every element.
	 */
	~Intrusive_List() { clear(); }

	/**
	 * @brief Whether @p e is in this list.
	 * @param e Element.
	 * @return true if linked here.
	 */
	bool contains(const T& e) const { return (e.*Link).owner == this; }

	/**
	 * @brief Append @p e. No-op if @p e is already linked (here or elsewhere).
	 * @param e Element.
	 * @return true if appended.
	 */
	bool push_back(T& e) {
		Intrusive_Link<T>& l = e.*Link;
		if (l.linked()) {
			return false;
		}
		l.owner = this;
		l.prev = tail;
		l.next = nullptr;
		if (tail != nullptr) {
			(tail->*Link).next = &e;
		} else {
			head = &e;
		}
		tail = &e;
		count++;
		return true;
	}

	/**
	 * @brief Prepend @p e. No-op if @p e is already linked (here or elsewhere).
	 * @param e Element.
	 * @return true if prepended.
	 */
	bool push_front(T& e) {
		Intrusive_Link<T>& l = e.*Link;
		if (l.linked()) {
			return false;
		}
		l.owner = this;
		l.prev = nullptr;
		l.next = head;
		if (head != nullptr) {
			(head->*Link).prev = &e;
		} else {
			tail = &e;
		}
		head = &e;
		count++;
		return true;
	}

	/**
	 * @brief Unlink @p e if it is in this list.
	 * @param e Element.
	 * @return true if it was removed; false if it was not linked here.
	 */
	bool remove(T& e) {
		Intrusive_Link<T>& l = e.*Link;
		if (l.owner != this) {
			return false;
		}
		if (l.prev != nullptr) {
			(l.prev->*Link).next = l.next;
		} else {
			head = l.next;
		}
		if (l.next != nullptr) {
			(l.next->*Link).prev = l.prev;
		} else {
			tail = l.prev;
		}
		l.prev = nullptr;
		l.next = nullptr;
		l.owner = nullptr;
		count--;
		return true;
	}

	/**
	 * @brief Unlink and return the first element.
	 * @return It, or nullptr if empty.
	 */
	T* pop_front() {
		T* e = head;
		if (e != nullptr) {
			remove(*e);
		}
		return e;
	}

	/**
	 * @brief First element.
	 * @return It, or nullptr if empty.
	 */
	T* front() const { return head; }

	/**
	 * @brief Last element.
	 * @return It, or nullptr if empty.
	 */
	T* back() const { return tail; }

	/**
	 * @brief Element after @p e (for read-only walks).
	 * @param e A linked element.
	 * @return The next element, or nullptr.
	 */
	static T* next(const T& e) { return (e.*Link).next; }

	/**
	 * @brief Whether the list is empty.
	 * @return true if empty.
	 */
	bool empty() const { return head == nullptr; }

	/**
	 * @brief Number of elements.
	 * @return Size.
	 */
	size_t size() const { return count; }

	/**
	 * @brief Unlink every element.
	 */
	void clear() {
		while (pop_front() != nullptr) {
		}
	}

private:
	T* head = nullptr;
	T* tail = nullptr;
	size_t count = 0;
};

#endif /* PROXYSQL40 */

#endif /* __CLASS_INTRUSIVE_LIST_H */
