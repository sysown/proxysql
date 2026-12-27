/**
 * @file ProxySQL_Build_Id.cpp
 * @brief The build identity of this ProxySQL, for the plugin loader.
 *
 * Kept in a file of its own because it is rebuilt at every new commit (lib/Makefile).
 */

#include "ProxySQL_Build_Id.h"
#include "ProxySQL_PluginManager.h"

const char *proxysql_core_build_id() {
	return PROXYSQL_BUILD_ID;
}
