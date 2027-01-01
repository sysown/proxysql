// Linux/glibc only. Count allocator calls in the disposable proxy, separately from timing.
#define _GNU_SOURCE
#include <stddef.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
static _Atomic unsigned long long *counts;

__attribute__((constructor))
static void setup(void) {
    int fd = open(getenv("ALLOC_FILE"), O_RDWR);
    if (fd < 0) abort();
    counts = mmap(NULL, 32, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (counts == MAP_FAILED) abort();
    close(fd);
}

void *malloc(size_t size) {
    if (counts && counts[3] == (unsigned)gettid()) atomic_fetch_add_explicit(counts, 1, memory_order_relaxed);
    return __libc_malloc(size);
}
void *calloc(size_t n, size_t size) {
    if (counts && counts[3] == (unsigned)gettid()) atomic_fetch_add_explicit(counts+1, 1, memory_order_relaxed);
    return __libc_calloc(n, size);
}
void *realloc(void *ptr, size_t size) {
    if (counts && counts[3] == (unsigned)gettid()) atomic_fetch_add_explicit(counts+2, 1, memory_order_relaxed);
    return __libc_realloc(ptr, size);
}
