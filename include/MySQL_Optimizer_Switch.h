/**
 * @file MySQL_Optimizer_Switch.h
 * @brief Tracking of the MySQL session variable 'optimizer_switch' (#6815).
 *
 * MySQL applies 'SET optimizer_switch=...' on top of the session's current
 * value: only the flags the value names change. If the value contains
 * 'default', every flag is first reset to the global value, wherever
 * 'default' appears in the list.
 *
 * With multiplexing, a client session runs on backend connections that other
 * sessions used before. Replaying only the flags of the client's last SET would
 * apply them on top of whatever the connection carries, including the flags of
 * another session. ProxySQL therefore tracks, per client session, every flag
 * the session has set since its last 'default', and replays them after
 * 'default'. On any backend connection the result is the global value with the
 * session's flags: the value the session would have on a connection of its own.
 *
 * These functions have no dependency on ProxySQL state, for unit testing.
 */

#ifndef MYSQL_OPTIMIZER_SWITCH_H
#define MYSQL_OPTIMIZER_SWITCH_H

#include <string>

/**
 * @brief The tracked value of a session after it sets optimizer_switch.
 *
 * @param current The session's tracked value before the SET, or nullptr if it
 *   has none.
 * @param assignment The value of the client's SET.
 * @return The flags of @p current that @p assignment does not name, followed by
 *   the overrides of @p assignment. A flag assigned to 'default' is removed.
 *   If @p assignment contains 'default', no flag of @p current is kept. "default" if no flag remains. @p assignment unchanged
 *   if it is not a list of 'default' and '<flag>=on|off|default', each at most
 *   once. A malformed assignment is kept for MySQL to reject during replay.
 */
std::string mysql_optimizer_switch_assign(const char* current, const std::string& assignment);

/**
 * @brief The value of 'SET optimizer_switch' that applies a tracked value to a
 *   backend connection.
 *
 * @param value A value returned by mysql_optimizer_switch_assign().
 * @return 'default,' followed by @p value, so that the result does not depend on
 *   the connection's previous value. @p value unchanged if it already contains
 *   'default', or if it is not a valid list (see mysql_optimizer_switch_assign()).
 */
std::string mysql_optimizer_switch_replay_value(const char* value);

#endif // MYSQL_OPTIMIZER_SWITCH_H
