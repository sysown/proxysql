/**
 * @file plugin_build_id.cpp
 * @brief The build identity of a plugin. Compiled into every plugin (plugin_build_id.mk).
 *
 * The loader calls this before anything else in the plugin and refuses to go on unless
 * the string is the one of the ProxySQL that loads it: a plugin loads only into the
 * ProxySQL it was built with, same commit and same debug/release.
 */

#include "ProxySQL_Build_Id.h"

extern "C" __attribute__((visibility("default")))
const char *proxysql_plugin_build_id_v1() {
	return PROXYSQL_BUILD_ID;
}
