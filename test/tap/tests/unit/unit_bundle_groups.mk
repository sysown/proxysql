include unit_bundle_members.mk

UNIT_CORE_SUITES := core_unit_suite-t mysql_unit_suite-t pgsql_unit_suite-t \
	pgsql_backend_unit_suite-t query_unit_suite-t
UNIT_CORE_BUNDLE_PREREQS := $(TEST_HELPERS_OBJ) $(LIBPROXYSQLAR) $(STAGED_LIBPROXYSQLSO)
UNIT_CORE_BUNDLE_LIBS = $(TEST_HELPERS_OBJ) $(LDIRS) $(WHOLE_LIBPROXYSQL) $(STATIC_LIBS) $(MYLIBS) $(ALLOW_MULTI_DEF)

$(foreach suite,$(UNIT_CORE_SUITES),$(eval $(call unit_bundle,$(suite),$(filter $(UNIT_TESTS),$($(suite))),$(UNIT_CORE_BUNDLE_PREREQS),$$(UNIT_CORE_BUNDLE_LIBS),)))

ifeq ($(PROXYSQL40),1)
UNIT_PLUGIN_SUITES := mysqlx_session_unit_suite-t

$(addprefix $(ODIR)/unit-bundles/,$(addsuffix .o,$(mysqlx_session_unit_suite-t))): | $(MYSQLX_PROTO_OBJS)

MYSQLX_BUNDLE_SRCS := $(addprefix $(PROXYSQL_PATH)/plugins/mysqlx/src/mysqlx_,\
	session.cpp data_stream.cpp connection.cpp thread.cpp protocol.cpp config_store.cpp stats.cpp)
MYSQLX_BUNDLE_INCLUDES := -I$(PROXYSQL_PATH)/plugins/mysqlx/include -I$(MYSQLX_PROTO_DIR)
MYSQLX_BUNDLE_LIBS = $(MYSQLX_BUNDLE_SRCS) $(MYSQLX_PROTO_OBJS) $(UNIT_CORE_BUNDLE_LIBS) $(PROTOBUF_LIB) $(LZ4_LDIR)/liblz4.a -lpthread
$(eval $(call unit_bundle,mysqlx_session_unit_suite-t,$(mysqlx_session_unit_suite-t),$(UNIT_CORE_BUNDLE_PREREQS) $(MYSQLX_BUNDLE_SRCS) $(MYSQLX_PROTO_OBJS),$$(IDIRS) $(MYSQLX_BUNDLE_INCLUDES) $$(MYSQLX_BUNDLE_LIBS),$(MYSQLX_BUNDLE_INCLUDES)))

# Preserve the existing split between the two AI shards.
$(foreach suite,genai_g1_unit_suite-t genai_g2_unit_suite-t,$(eval $(call unit_bundle,$(suite),$($(suite)),$(UNIT_CORE_BUNDLE_PREREQS) $(GENAI_TEST_ARCHIVE),$(GENAI_TEST_ARCHIVE) $$(UNIT_CORE_BUNDLE_LIBS) -ldl,$(GENAI_PLUGIN_DEFINES) $(GENAI_PLUGIN_INCLUDE))))
endif

UNIT_BUNDLED_CASES := $(foreach suite,$(UNIT_CORE_SUITES) $(UNIT_PLUGIN_SUITES) $(AI_GENAI_UNIT_TESTS),$($(suite)))
REQUESTED_BUNDLED_CASES := $(filter $(UNIT_BUNDLED_CASES),$(MAKECMDGOALS))
ifneq ($(REQUESTED_BUNDLED_CASES),)
$(error Unit cases now build through their suites. See unit_bundle_members.mk for $(REQUESTED_BUNDLED_CASES))
endif

UNIT_BINARY_TARGETS := $(filter-out $(UNIT_BUNDLED_CASES),$(UNIT_TESTS)) $(UNIT_CORE_SUITES) $(UNIT_PLUGIN_SUITES)
