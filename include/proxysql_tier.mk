# The main build and standalone subdirectory builds must agree on the
# 3.1 class layouts. The 4.0 profile also includes these features.
ifeq ($(PROXYSQL31),0)
    $(error Build ProxySQL 3.0 from the v3.0 branch)
endif
ifneq ($(filter 3.0.% v3.0.%,$(GIT_VERSION) $(CURVER)),)
    $(error Build ProxySQL 3.0 from the v3.0 branch)
endif

override PROXYSQL31 := 1
PROXYSQLFFTO := 1
PROXYSQLTSDB := 1
PROXYSQLED25519 := 1
