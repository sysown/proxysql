# Standalone TAP builds can use an existing core without explicit tier flags.
# Select the connector for that core before makefiles_paths.mk sets its paths.
LIBPROXYSQLAR ?= $(PROXYSQL_PATH)/lib/libproxysql.a
ifeq ($(origin PROXYSQL40),undefined)
ifneq ($(wildcard $(LIBPROXYSQLAR)),)
PROXYSQL_TAP_CORE_TIER := $(shell if symbols=$$(nm "$(LIBPROXYSQLAR)" 2>/dev/null); then \
	if printf '%s\n' "$$symbols" | grep -q invoke_register_schemas_phase; then echo v40; else echo stable; fi; \
	else echo unreadable; fi)
ifeq ($(PROXYSQL_TAP_CORE_TIER),unreadable)
$(error Cannot inspect $(LIBPROXYSQLAR) to select the MariaDB connector)
endif
ifeq ($(PROXYSQL_TAP_CORE_TIER),v40)
PROXYSQL40 := 1
export PROXYSQL40
endif
endif
endif
