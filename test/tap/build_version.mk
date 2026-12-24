#!/bin/make -f
#
# The version string of a test build. The test Makefiles include this file before
# include/makefiles_vars.mk.
#
# Started by the top-level Makefile, a test build gets GIT_VERSION from it. Run in its
# own directory (`make -C test/tap/tests <name>-t`) it has none, and
# include/makefiles_vars.mk would set the plain `git describe`. With PROXYSQL40=1 that
# is not the string the ProxySQL binary carries: the top-level Makefile selects the
# series of the tier (4.0.x). A plugin loads only into a ProxySQL with the same string
# (plugins/plugin_build_id.mk), so a plugin built by such a test build, or a test that
# embeds the plugin loader, would not match. In that case the top-level Makefile is
# asked, as plugins/plugin_build_id.mk does, and the answer is passed to the builds
# started from here.

ifeq ($(origin GIT_VERSION),undefined)
# MAKEFLAGS is cleared: the question needs none of this make's options or job slots.
# MAKELEVEL is reset: the top-level Makefile selects the series only at level 0.
TAP_TOP_LEVEL_VERSION := $(shell MAKEFLAGS= MAKELEVEL=0 $(MAKE) -s --no-print-directory -C '$(PROXYSQL_PATH)' \
	$(if $(filter 1,$(PROXYSQL40)),PROXYSQL40=1) print-build-version 2>/dev/null)
# No answer (no top-level Makefile to ask, or MAKE replaced by a dry-run stand-in):
# GIT_VERSION stays unset, and include/makefiles_vars.mk sets it as it always did.
ifneq ($(TAP_TOP_LEVEL_VERSION),)
GIT_VERSION := $(TAP_TOP_LEVEL_VERSION)
export GIT_VERSION
endif
endif
