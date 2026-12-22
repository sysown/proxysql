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
# GIT_VERSION comes from the top-level Makefile. A plugin built by running make in its
# own directory takes the plain `git describe` string instead, which the core built by
# the top-level Makefile does not have: build plugins through the top-level Makefile.

PLUGIN_BUILD_ID_SRC := $(PROXYSQL_PATH)/plugins/plugin_build_id.cpp
PLUGIN_BUILD_ID_OBJ := $(ODIR)/plugin_build_id.o
PLUGIN_COMMIT_STAMP := $(ODIR)/.build_commit
PLUGIN_FLAVOR_STAMP := $(ODIR)/.build_flavor
PLUGIN_FLAVOR = $(if $(filter -DDEBUG,$(CXXFLAGS)),debug,release)

.PHONY: plugin_build_id_force
plugin_build_id_force:

# `cmp -s` leaves the stamp alone when nothing changed, so nothing is rebuilt.
$(PLUGIN_COMMIT_STAMP): plugin_build_id_force | $(ODIR)
	@printf '%s\n' '$(GIT_VERSION)' | cmp -s - $@ || printf '%s\n' '$(GIT_VERSION)' > $@

$(PLUGIN_FLAVOR_STAMP): plugin_build_id_force | $(ODIR)
	@printf '%s\n' '$(PLUGIN_FLAVOR)' | cmp -s - $@ || printf '%s\n' '$(PLUGIN_FLAVOR)' > $@

$(PLUGIN_BUILD_ID_OBJ): $(PLUGIN_BUILD_ID_SRC) $(PROXYSQL_PATH)/include/ProxySQL_Build_Id.h \
		$(PLUGIN_COMMIT_STAMP) $(PLUGIN_FLAVOR_STAMP) | $(ODIR)
	$(CXX) -c -o $@ $< $(CXXFLAGS) -I$(PROXYSQL_PATH)/include -DGITVERSION=\"$(GIT_VERSION)\"
