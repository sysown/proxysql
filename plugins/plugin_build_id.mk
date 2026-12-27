#!/bin/make -f
#
# Build identity of a plugin. Every plugin Makefile includes this file after ODIR and
# OBJS are set, then adds $(PLUGIN_BUILD_ID_OBJ) to its objects.
#
# A plugin loads only into the ProxySQL it was built with: same commit, same
# debug/release. The loader compares what the plugin's proxysql_plugin_build_id_v1()
# returns with its own string (include/ProxySQL_Build_Id.h).
#
#   PLUGIN_BUILD_ID_OBJ   The object that carries the string. It is the one object
#                         rebuilt at every new commit, so that a commit does not
#                         rebuild the whole plugin.
#   PLUGIN_FLAVOR_STAMP   Changes when the build goes from debug to release or back.
#                         Every object of the plugin must depend on it (or on a stamp
#                         of all its flags), so that the string never says "debug"
#                         over release objects, or the reverse.
#
# The version in the string is the one the top-level Makefile computes for a v4.0 build
# (`PROXYSQL40=1 make print-build-version`): the core carries that one. A build started
# by the top-level Makefile, or by a caller that passes GIT_VERSION, already has it.
# `make` run in the plugin's own directory does not: include/makefiles_vars.mk then
# sets GIT_VERSION to the plain `git describe`, which has another series. In that case
# the top-level Makefile is asked, so that the plugin loads into the core built from
# the top level, given the same debug/release flags.

PLUGIN_BUILD_ID_SRC := $(PROXYSQL_PATH)/plugins/plugin_build_id.cpp
PLUGIN_BUILD_ID_OBJ := $(ODIR)/plugin_build_id.o
PLUGIN_COMMIT_STAMP := $(ODIR)/.build_commit
PLUGIN_FLAVOR_STAMP := $(ODIR)/.build_flavor
# -DDEBUG=<value> defines DEBUG too: include/ProxySQL_Build_Id.h only asks whether it is defined.
PLUGIN_FLAVOR = $(if $(filter -DDEBUG -DDEBUG=%,$(CXXFLAGS)),debug,release)
ifeq ($(origin GIT_VERSION),file)
# MAKEFLAGS is cleared: the question needs none of this make's options or job slots.
# MAKELEVEL is reset: the top-level Makefile selects the series only at level 0, and the
# make it is asked through is deeper than that whenever another make started this one.
# Without an answer the plugin keeps GIT_VERSION.
PLUGIN_GIT_VERSION := $(or $(shell MAKEFLAGS= MAKELEVEL=0 $(MAKE) -s --no-print-directory -C '$(PROXYSQL_PATH)' PROXYSQL40=1 \
	$(if $(GIT_VERSION_BASE),GIT_VERSION_BASE='$(GIT_VERSION_BASE)') print-build-version 2>/dev/null),$(GIT_VERSION))
else
PLUGIN_GIT_VERSION := $(GIT_VERSION)
endif

.PHONY: plugin_build_id_force
plugin_build_id_force:

# `cmp -s` leaves the stamp alone when nothing changed, so nothing is rebuilt.
$(PLUGIN_COMMIT_STAMP): plugin_build_id_force | $(ODIR)
	@printf '%s\n' '$(PLUGIN_GIT_VERSION)' | cmp -s - $@ || printf '%s\n' '$(PLUGIN_GIT_VERSION)' > $@

$(PLUGIN_FLAVOR_STAMP): plugin_build_id_force | $(ODIR)
	@printf '%s\n' '$(PLUGIN_FLAVOR)' | cmp -s - $@ || printf '%s\n' '$(PLUGIN_FLAVOR)' > $@

$(PLUGIN_BUILD_ID_OBJ): $(PLUGIN_BUILD_ID_SRC) $(PROXYSQL_PATH)/include/ProxySQL_Build_Id.h \
		$(PLUGIN_COMMIT_STAMP) $(PLUGIN_FLAVOR_STAMP) | $(ODIR)
	$(CXX) -c -o $@ $< $(CXXFLAGS) -I$(PROXYSQL_PATH)/include -UGITVERSION -DGITVERSION=\"$(PLUGIN_GIT_VERSION)\"
