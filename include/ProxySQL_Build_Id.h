#ifndef __PROXYSQL_BUILD_ID_H
#define __PROXYSQL_BUILD_ID_H

/**
 * @file ProxySQL_Build_Id.h
 * @brief The identity of one build of ProxySQL: its commit and whether it is a debug build.
 *
 * PROXYSQL_BUILD_ID is the version string of the commit, with `_DEBUG` for a debug build:
 * for example `4.0.9-152-g31ed9cc` or `4.0.9-152-g31ed9cc_DEBUG`. It has the form of
 * what `proxysql --version` prints, and is that string in a build from scratch. In an
 * incremental build `--version` can be some commits behind, as most objects are not
 * rebuilt at a new commit; the build identity is.
 *
 * A plugin loads only into the ProxySQL it was built with. The core compiles the string
 * into lib/ProxySQL_Build_Id.cpp and every plugin into plugins/plugin_build_id.cpp; the
 * plugin loader refuses a plugin whose string differs from its own, or that has none.
 *
 * Only those two files include this header. Each is rebuilt at every new commit, which
 * is why no other source should take its version from here.
 */

#ifndef GITVERSION
#error "GITVERSION must be defined: build through the Makefiles, which pass -DGITVERSION"
#endif

#ifdef DEBUG
#define PROXYSQL_BUILD_ID GITVERSION "_DEBUG"
#else
#define PROXYSQL_BUILD_ID GITVERSION
#endif

#endif /* __PROXYSQL_BUILD_ID_H */
