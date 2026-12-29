# Opt-in microbenchmark; load after the unit-test Makefile. The same source can
# be compiled against an older worktree's core library by passing this file as
# the second -f argument to make.
DIGEST_CORPUS_BENCH_SOURCE := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/digest_corpus_bench.cpp)

digest_corpus_bench-t: $(DIGEST_CORPUS_BENCH_SOURCE) $(TEST_HELPERS_OBJ) $(LIBPROXYSQLAR) $(STAGED_LIBPROXYSQLSO)
	$(CXX) $< $(TEST_HELPERS_OBJ) $(IDIRS) $(LDIRS) $(filter-out -O0,$(OPT)) -O2 \
		$(WHOLE_LIBPROXYSQL) $(STATIC_LIBS) $(MYLIBS) $(ALLOW_MULTI_DEF) -o $@
