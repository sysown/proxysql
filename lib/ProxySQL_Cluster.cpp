#include <utility>
#include <unordered_set>
#include <functional>

#include "proxysql.h"
#include "proxysql_utils.h"
#include "cpp.h"
#ifndef SPOOKYV2
#include "SpookyV2.h"
#define SPOOKYV2
#endif

#include "prometheus_helpers.h"

#include "ProxySQL_Cluster.hpp"
#include "ProxySQL_PluginManager.h"
#include "MySQL_Authentication.hpp"
#include "MySQL_LDAP_Authentication.hpp"
#include "PgSQL_Authentication.h"
#include "PgSQL_Query_Processor.h"
#include "ProxySQL_StartupGate.h"
#include "proxysql_admin_global_sql_lock.h"
#include "ProxySQL_ClusterPluginHash.h"

#ifdef DEBUG
#define DEB "_DEBUG"
#else
#define DEB ""
#endif /* DEBUG */
#define PROXYSQL_CLUSTER_VERSION "0.4.0906" DEB

#define QUERY_ERROR_RATE 20

// Module name constants
namespace ClusterModules {
	const char* const MYSQL_QUERY_RULES = "mysql_query_rules";
	const char* const MYSQL_SERVERS = "mysql_servers";
	const char* const MYSQL_SERVERS_V2 = "mysql_servers_v2";
	const char* const MYSQL_USERS = "mysql_users";
	const char* const MYSQL_VARIABLES = "mysql_variables";
	const char* const PROXYSQL_SERVERS = "proxysql_servers";
	const char* const LDAP_VARIABLES = "ldap_variables";
	const char* const PGSQL_QUERY_RULES = "pgsql_query_rules";
	const char* const PGSQL_SERVERS = "pgsql_servers";
	const char* const PGSQL_SERVERS_V2 = "pgsql_servers_v2";
	const char* const PGSQL_USERS = "pgsql_users";
	const char* const PGSQL_VARIABLES = "pgsql_variables";
}

// Error message templates
namespace ErrorMessages {
	const char* const CLUSTER_FETCH_FAILED = "Fetching %s from peer %s:%d failed: %s";
	const char* const CLUSTER_FETCH_STARTED = "Fetching %s from peer %s:%d started. Expected checksum: %s";
	const char* const CLUSTER_FETCH_COMPLETED = "Fetching %s from peer %s:%d completed";
	const char* const MEMORY_ALLOCATION_FAILED = "Memory allocation failed in %s for %s\n";
	const char* const MYSQL_INIT_FAILED = "Unable to run mysql_init()\n";
	const char* const DIFFS_BEFORE_SYNC_FORMAT = "Not syncing due to 'admin-cluster_%s_diffs_before_sync=0'.\n";
}

// Runtime command templates
namespace RuntimeCommands {
	const char* const LOAD_ADMIN_VARIABLES = "LOAD ADMIN VARIABLES TO RUNTIME";
	const char* const LOAD_MYSQL_VARIABLES = "LOAD MYSQL VARIABLES TO RUNTIME";
	const char* const LOAD_LDAP_VARIABLES = "LOAD LDAP VARIABLES TO RUNTIME";
	const char* const LOAD_PGSQL_VARIABLES = "LOAD PGSQL VARIABLES TO RUNTIME";
}

// Debug/Info message templates
namespace DebugMessages {
	const char* const CLUSTER_PEER_CONNECTED = "Connecting to peer %s:%d\n";
	const char* const CLUSTER_PEER_THREAD_STARTED = "Thread started for peer %s:%d\n";
	const char* const CLUSTER_PEER_THREAD_STARTING = "Cluster: starting thread for peer %s:%d\n";
	const char* const CLUSTER_PEER_VERSION_MISMATCH = "Cluster: different ProxySQL version with peer %s:%d . Remote: %s . Self: %s\n";
	const char* const CLUSTER_PEER_UUID_SENT = "Sending CLUSTER_NODE_UUID %s to peer %s:%d\n";
	const char* const CLUSTER_PEER_UUID_SENT_INFO = "Cluster: sending CLUSTER_NODE_UUID %s to peer %s:%d\n";
	const char* const CHECKSUM_DIFFERENT = "Checksum for %s from peer %s:%d, version %llu, epoch %llu, checksum %s is different from local checksum %s";
	const char* const CHECKSUM_MATCHES = "Checksum for %s from peer %s:%d matches with local checksum %s";
	const char* const COMPUTED_CHECKSUM = "Computed checksum for %s from peer %s:%d : %s";
}

// SQL query constants
namespace SQLQueries {
	const char* const GLOBAL_CHECKSUM = "SELECT GLOBAL_CHECKSUM()";
	const char* const STATS_MYSQL_GLOBAL = "SELECT * FROM stats_mysql_global ORDER BY Variable_Name";
	const char* const RUNTIME_CHECKSUMS_VALUES = "SELECT * FROM runtime_checksums_values ORDER BY name";
	const char* const VERSION = "SELECT @@version";
	const char* const DELETE_MYSQL_QUERY_RULES = "DELETE FROM mysql_query_rules";
	const char* const DELETE_MYSQL_USERS = "DELETE FROM mysql_users";
	const char* const DELETE_MYSQL_LDAP_MAPPING = "DELETE FROM mysql_ldap_mapping";
	const char* const DELETE_MYSQL_SERVERS = "DELETE FROM mysql_servers";
	const char* const DELETE_MYSQL_QUERY_RULES_FAST_ROUTING = "DELETE FROM mysql_query_rules_fast_routing";
	const char* const DELETE_MYSQL_REPLICATION_HOSTGROUPS = "DELETE FROM mysql_replication_hostgroups";
	const char* const DELETE_MYSQL_GROUP_REPLICATION_HOSTGROUPS = "DELETE FROM mysql_group_replication_hostgroups";
	const char* const DELETE_MYSQL_GALERA_HOSTGROUPS = "DELETE FROM mysql_galera_hostgroups";
	const char* const DELETE_MYSQL_AWS_AURORA_HOSTGROUPS = "DELETE FROM mysql_aws_aurora_hostgroups";
	const char* const DELETE_MYSQL_HOSTGROUP_ATTRIBUTES = "DELETE FROM mysql_hostgroup_attributes";
	const char* const DELETE_MYSQL_SERVERS_SSL_PARAMS = "DELETE FROM mysql_servers_ssl_params";
	const char* const DELETE_MYSQL_AWS_RDS_BGD_HOSTGROUPS = "DELETE FROM mysql_aws_rds_bgd_hostgroups";
	const char* const DELETE_PGSQL_SERVERS = "DELETE FROM pgsql_servers";
	const char* const DELETE_PGSQL_REPLICATION_HOSTGROUPS = "DELETE FROM pgsql_replication_hostgroups";
	const char* const DELETE_PGSQL_HOSTGROUP_ATTRIBUTES = "DELETE FROM pgsql_hostgroup_attributes";
}

#define SAFE_SQLITE3_STEP(_stmt) do {\
  do {\
    rc=(*proxy_sqlite3_step)(_stmt);\
    if (rc!=SQLITE_DONE) {\
      assert(rc==SQLITE_LOCKED);\
      usleep(10);\
    }\
  } while (rc!=SQLITE_DONE);\
} while (0)

using std::vector;
using std::pair;
using std::string;

static char *NODE_COMPUTE_DELIMITER=(char *)"-gtyw23a-"; // a random string used for hashing

/**
 * @brief Checks a result set returned by a peer before its columns are read by index (#6676).
 * @param non_null Columns that must not be NULL; empty means every column.
 * @return False, after logging a warning, if 'result' is NULL, does not have 'num_fields' columns,
 *   or has NULL in a 'non_null' column. 'result' is rewound to its first row.
 */
static bool peer_resultset_ok(MYSQL_RES* result, unsigned int num_fields, const char* query,
	const char* hostname, int port, std::initializer_list<unsigned int> non_null = {}) {
	const char* error = nullptr;
	if (result == nullptr) {
		error = "no result set";
	} else if (mysql_num_fields(result) != num_fields) {
		error = "unexpected number of columns";
	} else {
		while (MYSQL_ROW row = mysql_fetch_row(result)) {
			for (unsigned int i = 0; i < num_fields && error == nullptr; i++) {
				const bool required = non_null.size() == 0 || std::find(non_null.begin(), non_null.end(), i) != non_null.end();
				if (required && row[i] == nullptr) error = "unexpected NULL";
			}
			if (error) break;
		}
		mysql_data_seek(result, 0);
	}
	if (error) {
		proxy_warning("Cluster: unexpected result set from peer %s:%d for '%s': %s . Skipping this sync\n", hostname, port, query, error);
	}
	return error == nullptr;
}

/**
 * Safely updates peer information by freeing existing allocations and creating new ones
 *
 * @param existing_hostname Pointer to existing hostname allocation (may be NULL)
 * @param existing_ip_addr Pointer to existing IP address allocation (may be NULL)
 * @param new_hostname New hostname to allocate (may be NULL)
 * @param new_ip_addr New IP address to allocate (may be NULL)
 *
 * @return Returns true if allocation succeeded, false on memory allocation failure
 */
static bool __attribute__((unused)) safe_update_peer_info(char** existing_hostname, char** existing_ip_addr,
                                   const char* new_hostname, const char* new_ip_addr) {
	// Free existing allocations
	if (*existing_hostname) {
		free(*existing_hostname);
		*existing_hostname = NULL;
	}
	if (*existing_ip_addr) {
		free(*existing_ip_addr);
		*existing_ip_addr = NULL;
	}

	// Allocate new values
	if (new_hostname) {
		*existing_hostname = strdup(new_hostname);
		if (*existing_hostname == NULL) {
			return false; // Memory allocation failed
		}
	}
	if (new_ip_addr) {
		*existing_ip_addr = strdup(new_ip_addr);
		if (*existing_ip_addr == NULL) {
			if (*existing_hostname) {
				free(*existing_hostname);
				*existing_hostname = NULL;
			}
			return false; // Memory allocation failed
		}
	}

	return true;
}

extern ProxySQL_Cluster * GloProxyCluster;
extern ProxySQL_Admin *GloAdmin;
extern MySQL_LDAP_Authentication* GloMyLdapAuth;
extern MySQL_Authentication* GloMyAuth;
extern PgSQL_Authentication *GloPgAuth;
extern PgSQL_Query_Processor* GloPgQPro;

#ifdef PROXYSQL40
// Runs "SELECT GLOBAL_UUID()" on an already-connected peer connection and, on
// success, stores the result via Update_Node_UUID(). Shared by the
// post-handshake fetch and the per-poll retry (both query the same statement
// on the same connection and apply the same result validation).
// Returns true when a UUID was fetched and stored.
static bool cluster_fetch_peer_uuid(MYSQL *conn, char *hostname, uint16_t port) {
	bool stored = false;
	int rc_uuid = mysql_query(conn, (char *)"SELECT GLOBAL_UUID()");
	if (rc_uuid == 0) {
		MYSQL_RES *uuid_res = mysql_store_result(conn);
		if (uuid_res) {
			MYSQL_ROW urow = mysql_fetch_row(uuid_res);
			if (urow && urow[0] && strnlen(urow[0], 64) > 0) {
				GloProxyCluster->Update_Node_UUID(hostname, port, urow[0]);
				stored = true;
			}
			mysql_free_result(uuid_res);
		}
	}
	return stored;
}

#endif /* PROXYSQL40 */

/**
 * @brief Sleeps for the specified time, or until the shutdown starts.
 */
static void cluster_monitor_sleep_ms(unsigned long ms) {
	while (ms > 0 && glovars.shutdown == 0) {
		const unsigned long step = std::min(ms, 100UL);
		usleep(step * 1000);
		ms -= step;
	}
}

/**
 * @brief Open connections to the Cluster peers, with a duplicate of their socket. Used by the shutdown to
 *  interrupt a thread that waits for the reply of a peer: these reads have no timeout.
 * @details A duplicate, because the client library closes its socket by itself after an error, and another
 *  connection could be already using the same number.
 */
static std::mutex peer_connections_mutex;
static std::unordered_map<MYSQL*, int> peer_connections;

static void forget_peer_connection(MYSQL* conn) {
	const std::lock_guard<std::mutex> lock(peer_connections_mutex);
	const auto it = peer_connections.find(conn);
	if (it != peer_connections.end()) {
		close(it->second);
		peer_connections.erase(it);
	}
}

/**
 * @brief Connects to a Cluster peer. The connection must be closed with 'peer_close'.
 * @return NULL if the connection fails, or if the shutdown already started.
 */
static MYSQL* peer_connect(MYSQL* conn, const char* host, const cluster_creds_t& creds, uint16_t port) {
	// After an error the monitoring thread connects again with the same handle, without closing it
	forget_peer_connection(conn);
	if (glovars.shutdown) return NULL;
	MYSQL* res = mysql_real_connect(conn, host, creds.user.c_str(), creds.pass.c_str(), NULL, port, NULL, 0);
	if (res) {
		const std::lock_guard<std::mutex> lock(peer_connections_mutex);
		peer_connections[conn] = dup(mysql_get_socket(conn));
	}
	return res;
}

static void peer_close(MYSQL* conn) {
	forget_peer_connection(conn);
	mysql_close(conn);
}

/**
 * @brief Makes fail any read or write in progress on the connections to the peers.
 */
static void interrupt_peer_connections() {
	const std::lock_guard<std::mutex> lock(peer_connections_mutex);
	for (const auto& connection : peer_connections) {
		shutdown(connection.second, SHUT_RDWR);
	}
}

void * ProxySQL_Cluster_Monitor_thread(void *args) {
	pthread_attr_t thread_attr;
	size_t tmp_stack_size=0;
	set_thread_name("ClusterMonitor", GloVars.set_thread_name);
	if (!pthread_attr_init(&thread_attr)) {
		if (!pthread_attr_getstacksize(&thread_attr , &tmp_stack_size )) {
			__sync_fetch_and_add(&GloVars.statuses.stack_memory_cluster_threads,tmp_stack_size);
		}
	}

	ProxySQL_Node_Address * node = (ProxySQL_Node_Address *)args;
	mysql_thread_init();
	pthread_detach(pthread_self());

	proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Thread started for peer %s:%d\n", node->hostname, node->port);

	proxy_info("Cluster: starting thread for peer %s:%d\n", node->hostname, node->port);
#ifdef PROXYSQL40
	// Peers are configured during startup, before plugins initialize. Do not
	// sync until the plugin lifecycle has finished (ProxySQL_StartupGate.h).
	proxysql_startup_gate_wait_for_runtime([] { return glovars.shutdown != 0; });
#endif /* PROXYSQL40 */
	char *query1 = (char *)"SELECT GLOBAL_CHECKSUM()"; // in future this will be used for "light check"
	char *query2 = (char *)"SELECT * FROM stats_mysql_global ORDER BY Variable_Name";
	char *query3 = (char *)"SELECT * FROM runtime_checksums_values ORDER BY name";
	bool rc_bool = true;
	int query_error_counter = 0;
	char *query_error = NULL;
	int cluster_check_status_frequency_count = 0;
#ifdef PROXYSQL40
	bool uuid_known = false; // set once GLOBAL_UUID() is successfully learned; avoids re-querying every poll iteration
#endif /* PROXYSQL40 */
	MYSQL *conn = mysql_init(NULL);

	if (conn==NULL) {
		proxy_error("Unable to run mysql_init()\n");
		goto __exit_monitor_thread;
	}
	while (glovars.shutdown == 0 && rc_bool == true) {
		cluster_creds_t creds(GloProxyCluster->get_credentials());

		if (creds.user.size()) { // do not monitor if the username is empty
			if (conn == NULL) {
				conn = mysql_init(NULL);
				if (conn==NULL) {
					proxy_error("Unable to run mysql_init()\n");
					goto __exit_monitor_thread;
				}
			}
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			// FIXME: add optional support for compression
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Connecting to peer %s:%d\n", node->hostname, node->port);
			MYSQL* rc_conn = peer_connect(conn, node->get_host_address(), creds, node->port);

			if (rc_conn) {
#ifdef PROXYSQL40
				// An endpoint may now serve a new node. Do not retain its old
				// identity, and retry if this connection's first UUID query fails.
				uuid_known = false;
				GloProxyCluster->Update_Node_UUID(node->hostname, node->port, "");
#endif /* PROXYSQL40 */
				MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

#ifdef PROXYSQL40
				int rc_query = mysql_query(conn, PROXYSQL_CLUSTER_PEER_IDENTITY_QUERY);
#else
				int rc_query = mysql_query(conn,(char *)"SELECT @@version");
#endif /* PROXYSQL40 */
				if (rc_query == 0) {
					query_error = NULL;
					query_error_counter = 0;
					MYSQL_RES *result = mysql_store_result(conn);
					MYSQL_ROW row;
					bool same_version = false;
					while ((row = mysql_fetch_row(result))) {
						if (row[0]) {
							const char* PROXYSQL_VERSION_ = GloMyLdapAuth == nullptr ? PROXYSQL_VERSION : PROXYSQL_VERSION"-Enterprise";
							bool compatible_peer = strcmp(row[0], PROXYSQL_VERSION_) == 0;
#ifdef PROXYSQL40
							if (compatible_peer) {
								// An older peer answers with the version column only.
								const bool hash_published = mysql_num_fields(result) >= 2 && row[1] != nullptr;
								const std::string local_hash = proxysql_cluster_local_plugin_set_hash();
								const std::string peer_hash = hash_published ? row[1] : "";
								compatible_peer = proxysql_cluster_plugin_set_compatible(
									local_hash, hash_published, peer_hash);
								if (!compatible_peer) {
									proxy_warning("Cluster: different plugin set with peer %s:%d . Remote plugin-set hash: %s . Self: %s\n",
										node->hostname, node->port,
										hash_published ? (peer_hash.empty() ? "(not yet computed)" : peer_hash.c_str()) : "(not published)",
										local_hash.empty() ? "(not yet computed)" : local_hash.c_str());
								}
							}
#endif /* PROXYSQL40 */
							if (compatible_peer) {
								proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Clustering with peer %s:%d . Remote version: %s . Self version: %s\n", node->hostname, node->port, row[0], PROXYSQL_VERSION_);
								proxy_info("Cluster: clustering with peer %s:%d . Remote version: %s . Self version: %s\n", node->hostname, node->port, row[0], PROXYSQL_VERSION_);
								same_version = true;
								std::string q = "PROXYSQL CLUSTER_NODE_UUID ";
								q += GloVars.uuid;
								q += " ";
								pthread_mutex_lock(&GloProxyCluster->admin_mysql_ifaces_mutex);
								q += GloProxyCluster->admin_mysql_ifaces;
								pthread_mutex_unlock(&GloProxyCluster->admin_mysql_ifaces_mutex);
								proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Sending CLUSTER_NODE_UUID %s to peer %s:%d\n", GloVars.uuid, node->hostname, node->port);
								proxy_info("Cluster: sending CLUSTER_NODE_UUID %s to peer %s:%d\n", GloVars.uuid, node->hostname, node->port);
								rc_query = mysql_query(conn, q.c_str());
#ifdef PROXYSQL40
								if (rc_query == 0) {
									if (cluster_fetch_peer_uuid(conn, node->hostname, node->port)) {
										uuid_known = true;
									}
								}
#endif /* PROXYSQL40 */
							} else if (strcmp(row[0], PROXYSQL_VERSION_) != 0) {
								proxy_warning("Cluster: different ProxySQL version with peer %s:%d . Remote: %s . Self: %s\n", node->hostname, node->port, row[0], PROXYSQL_VERSION_);
							}
						}
					}
					mysql_free_result(result);
					if (same_version == false) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Remote peer %s:%d proxysql version or plugin set is different. Closing connection\n", node->hostname, node->port);
						peer_close(conn);
						conn = mysql_init(NULL);
						int exit_after_N_seconds = 30; // hardcoded sleep time
						while (glovars.shutdown == 0 && exit_after_N_seconds) {
							cluster_monitor_sleep_ms(1000);
							exit_after_N_seconds--;
						}
						rc_query = 1;
					}
#ifdef PROXYSQL40
				} else {
					// connect succeeded but the initial "SELECT @@version" failed:
					// count it as a check failure for this cycle, same as a
					// GLOBAL_CHECKSUM() failure further below.
					GloProxyCluster->Update_Node_Failure(node->hostname, node->port);
#endif /* PROXYSQL40 */
				}
				while ( glovars.shutdown == 0 && rc_query == 0 && rc_bool == true) {
					unsigned long long start_time=monotonic_time();

					rc_query = mysql_query(conn,query1);
					if ( rc_query == 0 ) {
						query_error = NULL;
						query_error_counter = 0;
						MYSQL_RES *result = mysql_store_result(conn);
						if (!peer_resultset_ok(result, 1, query1, node->hostname, node->port)) {
#ifdef PROXYSQL40
							GloProxyCluster->Update_Node_Failure(node->hostname, node->port);
#endif
							mysql_free_result(result);
							rc_query = 1;
							continue;
						}
						//unsigned long long after_query_time=monotonic_time();
						//unsigned long long elapsed_time_us = (after_query_time - before_query_time);
#ifdef PROXYSQL40
						bool update_checksum = GloProxyCluster->Update_Global_Checksum(node->hostname, node->port, result, monotonic_time() - start_time);
#else
						bool update_checksum = GloProxyCluster->Update_Global_Checksum(node->hostname, node->port, result);
#endif
						mysql_free_result(result);
						// FIXME: update metrics are not updated for now. We only check checksum
						//rc_bool = GloProxyCluster->Update_Node_Metrics(node->hostname, node->port, result, elapsed_time_us);
#ifdef PROXYSQL40

						if (!uuid_known) {
							// The initial UUID fetch (right after the version handshake) can
							// fail transiently even though clustering is otherwise healthy.
							// Retry it on every successful poll iteration until it succeeds,
							// without re-querying once the UUID is known.
							if (cluster_fetch_peer_uuid(conn, node->hostname, node->port)) {
								uuid_known = true;
							}
						}
#endif /* PROXYSQL40 */

						if (update_checksum) {
							unsigned long long before_query_time=monotonic_time();
							rc_query = mysql_query(conn,query3);
							if ( rc_query == 0 ) {
								query_error = NULL;
								query_error_counter = 0;
								MYSQL_RES *result = mysql_store_result(conn);
								if (peer_resultset_ok(result, 4, query3, node->hostname, node->port)) {
									rc_bool = GloProxyCluster->Update_Node_Checksums(node->hostname, node->port, result);
								} else {
									// The global checksum is already cached: make the next poll fetch the checksums again.
									GloProxyCluster->Reset_Global_Checksums(true);
									rc_query = 1;
								}
								mysql_free_result(result);
							} else {
								query_error = query3;
								if (query_error_counter == 0) {
									unsigned long long after_query_time=monotonic_time();
									unsigned long long elapsed_time_us = (after_query_time - before_query_time);
									proxy_error(
										"Cluster: unable to run query on %s:%d using user %s after %llums : %s . Error: %s\n",
										node->hostname, node->port, creds.user.c_str(), elapsed_time_us/1000, query_error, mysql_error(conn)
									);
								}
								if (++query_error_counter == QUERY_ERROR_RATE) query_error_counter = 0;
							}
						} else {
							GloProxyCluster->Update_Node_Checksums(node->hostname, node->port);
						}
						if (rc_query == 0) {
							cluster_check_status_frequency_count++;
							int freq = __sync_fetch_and_add(&GloProxyCluster->cluster_check_status_frequency,0);
							if (freq && cluster_check_status_frequency_count >= freq) {
								cluster_check_status_frequency_count = 0;
								unsigned long long before_query_time=monotonic_time();
								rc_query = mysql_query(conn,query2);
								if ( rc_query == 0 ) {
									query_error = NULL;
									query_error_counter = 0;
									MYSQL_RES *result = mysql_store_result(conn);
									unsigned long long after_query_time=monotonic_time();
									unsigned long long elapsed_time_us = (after_query_time - before_query_time);
									if (peer_resultset_ok(result, 2, query2, node->hostname, node->port)) {
										rc_bool = GloProxyCluster->Update_Node_Metrics(node->hostname, node->port, result, elapsed_time_us);
									} else {
										rc_query = 1;
									}
									mysql_free_result(result);
								} else {
									query_error = query2;
									if (query_error_counter == 0) {
										unsigned long long after_query_time=monotonic_time();
										unsigned long long elapsed_time_us = (after_query_time - before_query_time);
										proxy_error(
											"Cluster: unable to run query on %s:%d using user %s after %llums : %s . Error: %s\n",
											node->hostname, node->port, creds.user.c_str(), elapsed_time_us/1000, query_error, mysql_error(conn)
										);
									}
									if (++query_error_counter == QUERY_ERROR_RATE) query_error_counter = 0;
								}
							}
						}
					} else {
						query_error = query1;
						if (query_error_counter == 0) {
							unsigned long long after_query_time=monotonic_time();
							unsigned long long elapsed_time_us = (after_query_time - start_time);
							proxy_error(
								"Cluster: unable to run query on %s:%d using user %s after %llums : %s . Error: %s\n",
								node->hostname, node->port, creds.user.c_str(), elapsed_time_us/1000, query_error, mysql_error(conn)
							);
						}
						if (++query_error_counter == QUERY_ERROR_RATE) query_error_counter = 0;
#ifdef PROXYSQL40
						GloProxyCluster->Update_Node_Failure(node->hostname, node->port);
#endif /* PROXYSQL40 */
					}
					unsigned long long end_time=monotonic_time();
					if (rc_query == 0) {
						unsigned long long elapsed_time = (end_time - start_time);
						unsigned long long e_ms = elapsed_time / 1000;
						int ci = __sync_fetch_and_add(&GloProxyCluster->cluster_check_interval_ms,0);
						if ((unsigned) ci > e_ms) {
							cluster_monitor_sleep_ms(ci-e_ms);
						}
					}
				}
				if (glovars.shutdown == 0) {
					// we arent' shutting down, but the query failed
				}
				if (conn->net.pvio) {
					peer_close(conn);
					conn = NULL;
					int ci = __sync_fetch_and_add(&GloProxyCluster->cluster_check_interval_ms,0);
					cluster_monitor_sleep_ms(ci);
				}
			} else {
				proxy_warning("Cluster: unable to connect to peer %s:%d . Error: %s\n", node->hostname, node->port, mysql_error(conn));
#ifdef PROXYSQL40
				GloProxyCluster->Update_Node_Failure(node->hostname, node->port);
#endif /* PROXYSQL40 */
				node->resolve_hostname();
				peer_close(conn);
				conn = mysql_init(NULL);
				int ci = __sync_fetch_and_add(&GloProxyCluster->cluster_check_interval_ms,0);
				cluster_monitor_sleep_ms(ci);
				cluster_monitor_sleep_ms(1000); // sleep for longer
			}
		} else {
			cluster_monitor_sleep_ms(1000);	// do not monitor if the username is empty
		}
		rc_bool = GloProxyCluster->Update_Node_Metrics(node->hostname, node->port, NULL, 0); // added extra check, see #1323
	}
__exit_monitor_thread:
	if (conn) {
		peer_close(conn);
	}
	proxy_info("Cluster: closing thread for peer %s:%d\n", node->hostname, node->port);
	delete node;
	mysql_thread_end();

	__sync_fetch_and_sub(&GloVars.statuses.stack_memory_cluster_threads,tmp_stack_size);
	// Must be last: after this the shutdown can destroy the modules
	ProxySQL_Cluster::monitor_threads_active.fetch_sub(1);

	return NULL;
}


static uint64_t generate_hash_proxysql_node(char *_hostname, uint16_t _port) {
	uint64_t hash1, hash2;
	SpookyHash myhash;
	myhash.Init(21,12); // rand
	myhash.Update(_hostname, strlen(_hostname));
	myhash.Update(NODE_COMPUTE_DELIMITER, strlen(NODE_COMPUTE_DELIMITER));
	myhash.Update(&_port, sizeof(_port));
	myhash.Final(&hash1,&hash2);
	return hash1;
}


void ProxySQL_Node_Metrics::reset() {
	memset(this, 0, sizeof(ProxySQL_Node_Metrics));
}

ProxySQL_Node_Entry::ProxySQL_Node_Entry(char *_hostname, uint16_t _port, uint64_t _weight, char * _comment) : 
	ProxySQL_Node_Entry(_hostname, _port, _weight, _comment, NULL) {
	// resolving DNS if available in Cache
	resolve_hostname();
}

ProxySQL_Node_Entry::ProxySQL_Node_Entry(char* _hostname, uint16_t _port, uint64_t _weight, char* _comment, char* ip) {
	hash = 0;
	global_checksum = 0;
	ip_addr = NULL;
	hostname = NULL;
#ifdef PROXYSQL40
	uuid = NULL;
	last_success_at_us = 0;
	global_version = 0;
	checks_ok = 0;
	checks_err = 0;
#endif /* PROXYSQL40 */
	if (_hostname) {
		hostname = strdup(_hostname);
	}
	port = _port;
	weight = _weight;
	if (_comment == NULL) {
		comment = strdup((char*)"");
	} else {
		comment = strdup(_comment);
	}

	if (ip) {
		ip_addr = strdup(ip);
	}

	active = false;
	hash = generate_hash_proxysql_node(_hostname, _port);
	metrics_idx = 0;
	metrics = (ProxySQL_Node_Metrics**)malloc(sizeof(ProxySQL_Node_Metrics*) * PROXYSQL_NODE_METRICS_LEN);
	for (int i = 0; i < PROXYSQL_NODE_METRICS_LEN; i++) {
		metrics[i] = new ProxySQL_Node_Metrics();
	}
	proxy_info("Created new Cluster Node Entry for host %s:%d\n", hostname, port);
}

ProxySQL_Node_Entry::~ProxySQL_Node_Entry() {
	proxy_info("Destroyed Cluster Node Entry for host %s:%d\n",hostname,port);
	if (hostname) {
		free(hostname);
		hostname = NULL;
	}
	if (comment) {
		free(comment);
		comment = NULL;
	}
	if (ip_addr) {
		free(ip_addr);
		ip_addr = NULL;
#ifdef PROXYSQL40
	}
	if (uuid) {
		free(uuid);
		uuid = NULL;
#endif /* PROXYSQL40 */
	}
	for (int i = 0; i < PROXYSQL_NODE_METRICS_LEN ; i++) {
		delete metrics[i];
		metrics[i] = NULL;
	}
	free(metrics);
	metrics = NULL;
}

void ProxySQL_Node_Entry::resolve_hostname() {
	if (ip_addr) {
		free(ip_addr);
		ip_addr = NULL;
	}
	if (hostname && port) {
		size_t ip_count = 0;
		const std::string& ip = MySQL_Monitor::dns_lookup(hostname, false, &ip_count);

		if (ip_count > 1) {
			proxy_warning("ProxySQL Cluster node '%s' has more than one (%ld) mapped IP address: under some circumstances this may lead to undefined behavior. It is recommended to provide IP address or hostname with only one resolvable IP.\n",
				hostname, ip_count);
		}

		if (ip.empty() == false) {
			ip_addr = strdup(ip.c_str());
		}
	}
}

bool ProxySQL_Node_Entry::get_active() {
	return active;
}

void ProxySQL_Node_Entry::set_active(bool a) {
	active = a;
}

uint64_t ProxySQL_Node_Entry::get_weight() {
	return weight;
}

void ProxySQL_Node_Entry::set_weight(uint64_t w) {
	weight = w;
#ifdef PROXYSQL40
}

void ProxySQL_Node_Entry::set_uuid(const char* u) {
	if (uuid) {
		free(uuid);
		uuid = NULL;
	}
	if (u) {
		uuid = strdup(u);
	}
#endif /* PROXYSQL40 */
}

void ProxySQL_Node_Entry::set_comment(char *s) {
	if (comment) {
		free(comment);
	}
	if (s==NULL) {
		comment = strdup((char *)"");
	} else {
		comment = strdup(s);
	}
}

ProxySQL_Node_Metrics * ProxySQL_Node_Entry::get_metrics_curr() {
	ProxySQL_Node_Metrics *m = metrics[metrics_idx];
	return m;
}

ProxySQL_Node_Metrics * ProxySQL_Node_Entry::get_metrics_prev() {
	ProxySQL_Node_Metrics *m = metrics[metrics_idx_prev];
	return m;
}

/**
 * @brief Processes checksum updates from a cluster peer and triggers synchronization when needed.
 *
 * This function is the core of ProxySQL's cluster monitoring and synchronization system. It processes
 * checksum data received from peer nodes, compares it with local checksums, and initiates synchronization
 * when differences are detected and thresholds are met.
 *
 * The function processes checksums for the following modules:
 * MySQL modules:
 * - admin_variables: ProxySQL admin configuration
 * - mysql_query_rules: MySQL query routing rules
 * - mysql_servers_v2: MySQL server configuration
 * - runtime_mysql_servers: Runtime MySQL server status
 * - mysql_users: MySQL user credentials
 * - mysql_variables: MySQL server variables
 * - ldap_variables: LDAP authentication settings
 * - proxysql_servers: ProxySQL cluster node configuration
 *
 * PostgreSQL modules:
 * - pgsql_query_rules: PostgreSQL query routing rules
 * - pgsql_servers_v2: PostgreSQL server configuration
 * - runtime_pgsql_servers: Runtime PostgreSQL server status
 * - pgsql_users: PostgreSQL user credentials
 *
 * Synchronization Logic:
 * 1. For each module, it compares local and peer checksums
 * 2. If checksums differ, it checks the epoch timestamp to determine recency
 * 3. If the peer is more recent and diff_check exceeds configured thresholds, sync is triggered
 * 4. Conflict resolution handles cases where multiple nodes have the same epoch
 * 5. Appropriate pull functions are called to fetch updated configuration
 *
 * Thresholds and Configuration:
 * Each module has a corresponding *_diffs_before_sync variable that controls how many
 * consecutive differences must be observed before triggering synchronization. This prevents
 * excessive network traffic due to transient changes.
 *
 * @param _r MySQL result set containing checksum data from a peer node
 *
 * @note This function is thread-safe and requires GloVars.checksum_mutex to be held
 * @note The function logs detailed information about checksum changes and synchronization decisions
 * @note Metrics are updated to track successful and failed synchronization attempts
 * @see ProxySQL_Cluster::pull_mysql_query_rules_from_peer()
 * @see ProxySQL_Cluster::pull_pgsql_query_rules_from_peer()
 * @see ProxySQL_Cluster::pull_pgsql_users_from_peer()
 * @see ProxySQL_Cluster::pull_pgsql_servers_v2_from_peer()
 * @see cluster_*_diffs_before_sync variables
 */
/**
 * @brief Helper function to process checksum updates for cluster components
 *
 * @param row MySQL row containing checksum data (row[0] contains component name)
 * @param checksum Reference to the node's checksum value
 * @param global_checksum Reference to the global checksum value
 * @param now Current timestamp
 * @param diff_flag Flag indicating if sync should be delayed
 * @param diff_sync_msg Message for when sync is disabled
 * @param hostname Peer hostname for logging
 * @param port Peer port for logging
 */
static void process_component_checksum(
	MYSQL_ROW row,
	ProxySQL_Checksum_Value_2& checksum,
	ProxySQL_Checksum_Value& global_checksum,
	time_t now,
	bool diff_flag,
	const char* diff_sync_msg,
	const char* hostname,
	int port
) {
	checksum.version = atoll(row[1]);
	checksum.epoch = atoll(row[2]);
	checksum.last_updated = now;

	const char *checksum_source = row[3] ? row[3] : "";
	if (strcmp(checksum.checksum, checksum_source)) {
		snprintf(checksum.checksum, ProxySQL_Checksum_Value_LENGTH, "%s", checksum_source);
		checksum.last_changed = now;
		checksum.diff_check = 1;
		const char* no_sync_message = NULL;

		if (diff_flag) {
			no_sync_message = "Not syncing yet ...\n";
		} else {
			no_sync_message = diff_sync_msg;
		}

		proxy_info(
			"Cluster: detected a new checksum for %s from peer %s:%d, version %llu, epoch %llu, checksum %s . %s",
			row[0], hostname, port, checksum.version, checksum.epoch, checksum.checksum, no_sync_message
		);

		if (strcmp(checksum.checksum, global_checksum.checksum) == 0) {
			proxy_info(
				"Cluster: checksum for %s from peer %s:%d matches with local checksum %s , we won't sync.\n",
				row[0], hostname, port, global_checksum.checksum
			);
		}
	} else {
		checksum.diff_check++;
		proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Checksum for %s from peer %s:%d unchanged (version %llu, epoch %llu, checksum %s vs own %s). Incremented diff_check to %d.\n",
			row[0], hostname, port, checksum.version, checksum.epoch, checksum.checksum, global_checksum.checksum, checksum.diff_check);
	}

	if (strcmp(checksum.checksum, global_checksum.checksum) == 0) {
		checksum.diff_check = 0;
		proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Checksum for %s from peer %s:%d matches with local checksum %s, reset diff_check to 0.\n",
			row[0], hostname, port, global_checksum.checksum);
	}
}


void ProxySQL_Node_Entry::set_checksums(MYSQL_RES *_r) {
	MYSQL_ROW row;
	time_t now = time(NULL);

	
	pthread_mutex_lock(&GloVars.checksum_mutex);

	// Data-driven mapping of module names to their checksum fields and sync configuration
	struct ChecksumModuleInfo {
		const char* module_name;
		ProxySQL_Checksum_Value_2* local_checksum;
		ProxySQL_Checksum_Value* global_checksum;
		std::atomic<int> ProxySQL_Cluster::*diff_member;

		// Sync decision fields (used only for modules that need special sync processing)
		const char* sync_command;           // "admin", "mysql", "ldap" for pull_global_variables_from_peer()
		const char* load_runtime_command;   // Command name for warning messages
		int sync_conflict_counter;          // Counter for epoch conflicts
		int sync_delayed_counter;           // Counter for version=1 delays

		bool (*enabled_check)();   // Function to check if module is enabled (nullptr for always enabled)

		// Suffix for the admin-cluster_*_diffs_before_sync variable name used in log messages.
		// When nullptr, module_name is used.  Needed for modules where the variable name
		// differs from the module name (e.g. mysql_servers_v2 uses mysql_servers).
		const char* sync_var_suffix;
	};

	// Initialize all supported modules with their respective checksum field pointers
	ChecksumModuleInfo modules[] = {
		{"admin_variables", &checksums_values.admin_variables, &GloVars.checksums_values.admin_variables, &ProxySQL_Cluster::cluster_admin_variables_diffs_before_sync,
		 "admin", RuntimeCommands::LOAD_ADMIN_VARIABLES,
		 static_cast<int>(p_cluster_counter::sync_conflict_admin_variables_share_epoch),
		 static_cast<int>(p_cluster_counter::sync_delayed_admin_variables_version_one), nullptr, nullptr},
		{ClusterModules::MYSQL_QUERY_RULES, &checksums_values.mysql_query_rules, &GloVars.checksums_values.mysql_query_rules, &ProxySQL_Cluster::cluster_mysql_query_rules_diffs_before_sync,
		 nullptr, nullptr, 0, 0, nullptr, nullptr},
		{ClusterModules::MYSQL_SERVERS, &checksums_values.mysql_servers, &GloVars.checksums_values.mysql_servers, &ProxySQL_Cluster::cluster_mysql_servers_diffs_before_sync,
		 nullptr, nullptr, 0, 0, nullptr, nullptr},
		{ClusterModules::MYSQL_SERVERS_V2, &checksums_values.mysql_servers_v2, &GloVars.checksums_values.mysql_servers_v2, &ProxySQL_Cluster::cluster_mysql_servers_diffs_before_sync,
		 nullptr, nullptr, 0, 0, nullptr, "mysql_servers"},
		{ClusterModules::MYSQL_USERS, &checksums_values.mysql_users, &GloVars.checksums_values.mysql_users, &ProxySQL_Cluster::cluster_mysql_users_diffs_before_sync,
		 nullptr, nullptr, 0, 0, nullptr, nullptr},
		{ClusterModules::MYSQL_VARIABLES, &checksums_values.mysql_variables, &GloVars.checksums_values.mysql_variables, &ProxySQL_Cluster::cluster_mysql_variables_diffs_before_sync,
		 "mysql", RuntimeCommands::LOAD_MYSQL_VARIABLES,
		 static_cast<int>(p_cluster_counter::sync_conflict_mysql_variables_share_epoch),
		 static_cast<int>(p_cluster_counter::sync_delayed_mysql_variables_version_one), nullptr, nullptr},
		{ClusterModules::PROXYSQL_SERVERS, &checksums_values.proxysql_servers, &GloVars.checksums_values.proxysql_servers, &ProxySQL_Cluster::cluster_proxysql_servers_diffs_before_sync,
		 nullptr, nullptr, 0, 0, nullptr, nullptr},
		{ClusterModules::LDAP_VARIABLES, &checksums_values.ldap_variables, &GloVars.checksums_values.ldap_variables, &ProxySQL_Cluster::cluster_ldap_variables_diffs_before_sync,
		 "ldap", RuntimeCommands::LOAD_LDAP_VARIABLES,
		 static_cast<int>(p_cluster_counter::sync_conflict_ldap_variables_share_epoch),
		 static_cast<int>(p_cluster_counter::sync_delayed_ldap_variables_version_one),
		 []() { return GloMyLdapAuth != nullptr; }, nullptr},
		{ClusterModules::PGSQL_QUERY_RULES, &checksums_values.pgsql_query_rules, &GloVars.checksums_values.pgsql_query_rules, &ProxySQL_Cluster::cluster_pgsql_query_rules_diffs_before_sync,
		 nullptr, nullptr, 0, 0, nullptr, nullptr},
		{ClusterModules::PGSQL_SERVERS, &checksums_values.pgsql_servers, &GloVars.checksums_values.pgsql_servers, &ProxySQL_Cluster::cluster_pgsql_servers_diffs_before_sync,
		 nullptr, nullptr, 0, 0, nullptr, nullptr},
		{ClusterModules::PGSQL_SERVERS_V2, &checksums_values.pgsql_servers_v2, &GloVars.checksums_values.pgsql_servers_v2, &ProxySQL_Cluster::cluster_pgsql_servers_diffs_before_sync,
		 nullptr, nullptr, 0, 0, nullptr, "pgsql_servers"},
		{ClusterModules::PGSQL_USERS, &checksums_values.pgsql_users, &GloVars.checksums_values.pgsql_users, &ProxySQL_Cluster::cluster_pgsql_users_diffs_before_sync,
		 nullptr, nullptr, 0, 0, nullptr, nullptr},
		{ClusterModules::PGSQL_VARIABLES, &checksums_values.pgsql_variables, &GloVars.checksums_values.pgsql_variables, &ProxySQL_Cluster::cluster_pgsql_variables_diffs_before_sync,
		 "pgsql", RuntimeCommands::LOAD_PGSQL_VARIABLES,
		 static_cast<int>(p_cluster_counter::sync_conflict_pgsql_variables_share_epoch),
		 static_cast<int>(p_cluster_counter::sync_delayed_pgsql_variables_version_one), nullptr, nullptr}
	};

	while ( _r && (row = mysql_fetch_row(_r))) {
		// Data-driven approach: find the matching module and process it
		for (const auto& module : modules) {
			if (strcmp(row[0], module.module_name) == 0) {
				// Skip module if not enabled (for modules with optional dependencies like LDAP)
				if (module.enabled_check && !module.enabled_check()) {
					break;
				}

				// Get diff threshold using member pointer with atomic load
				unsigned int diff_threshold = (unsigned int)(GloProxyCluster->*(module.diff_member)).load();

				// Generate generalized sync message using the actual variable suffix
				char sync_msg[256];
				const char* var_suffix = module.sync_var_suffix ? module.sync_var_suffix : module.module_name;
				snprintf(sync_msg, sizeof(sync_msg), ErrorMessages::DIFFS_BEFORE_SYNC_FORMAT, var_suffix);

				process_component_checksum(
					row,
					*module.local_checksum,
					*module.global_checksum,
					now, diff_threshold,
					sync_msg,
					hostname, port
				);
				break;
			}
		}
	}
	if (_r == NULL) {
		// Update diff_check counters for all modules using data-driven approach
		size_t module_count = sizeof(modules) / sizeof(modules[0]);
		for (size_t i = 0; i < module_count; i++) {
			ProxySQL_Checksum_Value_2* local_v = modules[i].local_checksum;
			ProxySQL_Checksum_Value* global_v = modules[i].global_checksum;

			if (local_v && global_v) {
				local_v->last_updated = now;
				if (strcmp(local_v->checksum, global_v->checksum) == 0) {
					local_v->diff_check = 0;
				}
				if (local_v->diff_check) {
					local_v->diff_check++;
				}
			}
		}
	}
	pthread_mutex_unlock(&GloVars.checksum_mutex);
	// we now do a series of checks, and we take action
	// note that this is done outside the critical section
	// as mutex on GloVars.checksum_mutex is already released

	// Set of modules that need special sync decision processing (admin_variables, mysql_variables, ldap_variables, pgsql_variables)
	const std::unordered_set<std::string> sync_enabled_modules = {
		"admin_variables",
		"mysql_variables",
		"ldap_variables",
		"pgsql_variables"
	};

	// Process sync decisions for modules that need special sync processing
	for (const auto& module : modules) {
		// Only process modules that are in the sync_enabled_modules set
		if (sync_enabled_modules.find(module.module_name) == sync_enabled_modules.end()) {
			continue;
		}

		// Skip module if not enabled (for modules with optional dependencies like LDAP)
		if (module.enabled_check && !module.enabled_check()) {
			continue;
		}

		// Skip modules that don't have sync configuration (those with nullptr sync_command)
		if (!module.sync_command) {
			continue;
		}

		// Get diff threshold using member pointer with atomic load
		unsigned int diff_threshold = (unsigned int)(GloProxyCluster->*(module.diff_member)).load();

		if (diff_threshold > 0) {
			ProxySQL_Checksum_Value_2 *v = module.local_checksum;
			unsigned long long own_version = __sync_fetch_and_add(&module.global_checksum->version, 0);
			unsigned long long own_epoch = __sync_fetch_and_add(&module.global_checksum->epoch, 0);
			char* own_checksum = __sync_fetch_and_add(&module.global_checksum->checksum, 0);
			const string expected_checksum { v->checksum };

			if (v->version > 1) {
				if (
					(own_version == 1) // we just booted
					||
					(v->epoch > own_epoch) // epoch is newer
				) {
					if (v->diff_check >= diff_threshold) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with %s version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, module.module_name, v->version, v->epoch, v->diff_check, own_version, own_epoch);
						proxy_info("Cluster: detected a peer %s:%d with %s version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, module.module_name, v->version, v->epoch, v->diff_check, own_version, own_epoch);
						GloProxyCluster->pull_global_variables_from_peer(module.sync_command, expected_checksum, v->epoch);
					}
				}
				if ((v->epoch == own_epoch) && v->diff_check && ((v->diff_check % (diff_threshold*10)) == 0)) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with %s version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until %s is executed on candidate master.\n", hostname, port, module.module_name, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_threshold * 10), module.load_runtime_command);
					proxy_error("Cluster: detected a peer %s:%d with %s version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until %s is executed on candidate master.\n", hostname, port, module.module_name, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_threshold*10), module.load_runtime_command);
					GloProxyCluster->metrics.p_counter_array[module.sync_conflict_counter]->Increment();
				}
			} else {
				if (v->diff_check && (v->diff_check % (diff_threshold*10)) == 0) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with %s version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until %s is executed on candidate master.\n", hostname, port, module.module_name, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_threshold * 10), module.load_runtime_command);
					proxy_warning("Cluster: detected a peer %s:%d with %s version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until %s is executed on candidate master.\n", hostname, port, module.module_name, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_threshold*10), module.load_runtime_command);
					GloProxyCluster->metrics.p_counter_array[module.sync_delayed_counter]->Increment();
				}
			}
		}
	}

	// Synchronization for all non-variable modules is handled below.
	ProxySQL_Checksum_Value_2 *v = nullptr;

	unsigned int diff_mqr = (unsigned int)GloProxyCluster->cluster_mysql_query_rules_diffs_before_sync.load();
	unsigned int diff_ms = (unsigned int)GloProxyCluster->cluster_mysql_servers_diffs_before_sync.load();
	unsigned int diff_mu = (unsigned int)GloProxyCluster->cluster_mysql_users_diffs_before_sync.load();
	unsigned int diff_pqr = (unsigned int)GloProxyCluster->cluster_pgsql_query_rules_diffs_before_sync.load();
	unsigned int diff_ms_pgsql = (unsigned int)GloProxyCluster->cluster_pgsql_servers_diffs_before_sync.load();
	unsigned int diff_mu_pgsql = (unsigned int)GloProxyCluster->cluster_pgsql_users_diffs_before_sync.load();
	unsigned int diff_ps = (unsigned int)GloProxyCluster->cluster_proxysql_servers_diffs_before_sync.load();

	if (diff_mqr) {
		unsigned long long own_version = __sync_fetch_and_add(&GloVars.checksums_values.mysql_query_rules.version,0);
		unsigned long long own_epoch = __sync_fetch_and_add(&GloVars.checksums_values.mysql_query_rules.epoch,0);
		char* own_checksum = __sync_fetch_and_add(&GloVars.checksums_values.mysql_query_rules.checksum,0);
		v = &checksums_values.mysql_query_rules;
		const std::string v_exp_checksum { v->checksum };

		if (v->version > 1) {
			if ((own_version == 1) || (v->epoch > own_epoch)) {
				if (v->diff_check >= diff_mqr) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_query_rules version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					proxy_info("Cluster: detected a peer %s:%d with mysql_query_rules version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					GloProxyCluster->pull_mysql_query_rules_from_peer(v_exp_checksum, v->epoch);
				}
			}
			if ((v->epoch == own_epoch) && v->diff_check && ((v->diff_check % (diff_mqr*10)) == 0)) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_query_rules version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD MYSQL QUERY RULES TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_mqr * 10));
				proxy_error("Cluster: detected a peer %s:%d with mysql_query_rules version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD MYSQL QUERY RULES TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_mqr*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_conflict_mysql_query_rules_share_epoch]->Increment();
			}
		} else {
			if (v->diff_check && (v->diff_check % (diff_mqr*10)) == 0) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_query_rules version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD MYSQL QUERY RULES TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_mqr * 10));
				proxy_warning("Cluster: detected a peer %s:%d with mysql_query_rules version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD MYSQL QUERY RULES TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_mqr*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_delayed_mysql_query_rules_version_one]->Increment();
			}
		}
	}

	if (diff_ms) {
		mysql_servers_sync_algorithm mysql_server_sync_algo = (mysql_servers_sync_algorithm)__sync_fetch_and_add(&GloProxyCluster->cluster_mysql_servers_sync_algorithm, 0);
		if (mysql_server_sync_algo == mysql_servers_sync_algorithm::auto_select) {
			mysql_server_sync_algo = (GloVars.global.my_monitor == false) ?
				mysql_servers_sync_algorithm::runtime_mysql_servers_and_mysql_servers_v2 : mysql_servers_sync_algorithm::mysql_servers_v2;
		}

		v = &checksums_values.mysql_servers_v2;
		const unsigned long long own_version = __sync_fetch_and_add(&GloVars.checksums_values.mysql_servers_v2.version, 0);
		const unsigned long long own_epoch = __sync_fetch_and_add(&GloVars.checksums_values.mysql_servers_v2.epoch, 0);
		const char* own_checksum = __sync_fetch_and_add(&GloVars.checksums_values.mysql_servers_v2.checksum, 0);
		bool runtime_mysql_servers_already_loaded = false;

		if (v->version > 1) {
			if ((own_version == 1) || (v->epoch > own_epoch)) {
				if (v->diff_check >= diff_ms) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_servers_v2 version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					proxy_info("Cluster: detected a peer %s:%d with mysql_servers_v2 version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);

					ProxySQL_Checksum_Value_2* runtime_mysql_server_checksum = &checksums_values.mysql_servers;
					const bool fetch_runtime = (mysql_server_sync_algo == mysql_servers_sync_algorithm::runtime_mysql_servers_and_mysql_servers_v2);

					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetch mysql_servers_v2:'YES', mysql_servers:'%s' from peer %s:%d\n", (fetch_runtime ? "YES" : "NO"), hostname, port);
					proxy_info("Cluster: Fetch mysql_servers_v2:'YES', mysql_servers:'%s' from peer %s:%d\n", (fetch_runtime ? "YES" : "NO"), hostname, port);

					GloProxyCluster->pull_mysql_servers_v2_from_peer({ v->checksum, static_cast<time_t>(v->epoch) },
							{ runtime_mysql_server_checksum->checksum, static_cast<time_t>(runtime_mysql_server_checksum->epoch) }, fetch_runtime);

					runtime_mysql_servers_already_loaded = fetch_runtime;
				}
			}
			if ((v->epoch == own_epoch) && v->diff_check && ((v->diff_check % (diff_ms * 10)) == 0)) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_servers_v2 version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD MYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_ms * 10));
				proxy_error("Cluster: detected a peer %s:%d with mysql_servers_v2 version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD MYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_ms * 10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_conflict_mysql_servers_share_epoch]->Increment();
			}
		} else {
			if (v->diff_check && (v->diff_check % (diff_ms * 10)) == 0) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_servers_v2 version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD MYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_ms * 10));
				proxy_warning("Cluster: detected a peer %s:%d with mysql_servers_v2 version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD MYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_ms * 10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_delayed_mysql_servers_version_one]->Increment();
			}
		}

		if (mysql_server_sync_algo == mysql_servers_sync_algorithm::runtime_mysql_servers_and_mysql_servers_v2 && runtime_mysql_servers_already_loaded == false) {
			v = &checksums_values.mysql_servers;
			unsigned long long own_version = __sync_fetch_and_add(&GloVars.checksums_values.mysql_servers.version, 0);
			unsigned long long own_epoch = __sync_fetch_and_add(&GloVars.checksums_values.mysql_servers.epoch, 0);
			char* own_checksum = __sync_fetch_and_add(&GloVars.checksums_values.mysql_servers.checksum, 0);

			if (v->version > 1) {
				if ((own_version == 1) || (v->epoch > own_epoch)) {
					if (v->diff_check >= diff_ms) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_servers version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
						proxy_info("Cluster: detected a peer %s:%d with mysql_servers version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
						GloProxyCluster->pull_runtime_mysql_servers_from_peer({ v->checksum, static_cast<time_t>(v->epoch) });
					}
				}
				if ((v->epoch == own_epoch) && v->diff_check && ((v->diff_check % (diff_ms * 10)) == 0)) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_servers version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD MYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_ms * 10));
					proxy_error("Cluster: detected a peer %s:%d with mysql_servers version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD MYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_ms * 10));
					GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_conflict_mysql_servers_share_epoch]->Increment();
				}
			} else {
				if (v->diff_check && (v->diff_check % (diff_ms * 10)) == 0) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_servers version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD MYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_ms * 10));
					proxy_warning("Cluster: detected a peer %s:%d with mysql_servers version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD MYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_ms * 10));
					GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_delayed_mysql_servers_version_one]->Increment();
				}
			}
		}
	}

	if (diff_mu) {
		v = &checksums_values.mysql_users;
		unsigned long long own_version = __sync_fetch_and_add(&GloVars.checksums_values.mysql_users.version,0);
		unsigned long long own_epoch = __sync_fetch_and_add(&GloVars.checksums_values.mysql_users.epoch,0);
		char* own_checksum = __sync_fetch_and_add(&GloVars.checksums_values.mysql_users.checksum,0);
		const std::string v_exp_checksum { v->checksum };

		if (v->version > 1) {
			if ((own_version == 1) || (v->epoch > own_epoch)) {
				if (v->diff_check >= diff_mu) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_users version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					proxy_info("Cluster: detected a peer %s:%d with mysql_users version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					GloProxyCluster->pull_mysql_users_from_peer(v_exp_checksum, v->epoch);
				}
			}
			if ((v->epoch == own_epoch) && v->diff_check && ((v->diff_check % (diff_mu*10)) == 0)) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_users version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD MYSQL USERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_mu * 10));
				proxy_error("Cluster: detected a peer %s:%d with mysql_users version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD MYSQL USERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_mu*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_conflict_mysql_users_share_epoch]->Increment();
			}
		} else {
			if (v->diff_check && (v->diff_check % (diff_mu*10)) == 0) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with mysql_users version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD MYSQL USERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_mu * 10));
				proxy_warning("Cluster: detected a peer %s:%d with mysql_users version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD MYSQL USERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_mu*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_delayed_mysql_users_version_one]->Increment();
			}
		}
	}

	if (diff_pqr) {
		v = &checksums_values.pgsql_query_rules;
		unsigned long long own_version = __sync_fetch_and_add(&GloVars.checksums_values.pgsql_query_rules.version,0);
		unsigned long long own_epoch = __sync_fetch_and_add(&GloVars.checksums_values.pgsql_query_rules.epoch,0);
		char* own_checksum = __sync_fetch_and_add(&GloVars.checksums_values.pgsql_query_rules.checksum,0);
		const std::string v_exp_checksum { v->checksum };

		if (v->version > 1) {
			if ((own_version == 1) || (v->epoch > own_epoch)) {
				if (v->diff_check >= diff_pqr) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with pgsql_query_rules version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					proxy_info("Cluster: detected a peer %s:%d with pgsql_query_rules version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					GloProxyCluster->pull_pgsql_query_rules_from_peer(v_exp_checksum, v->epoch);
				}
			}
			if ((v->epoch == own_epoch) && v->diff_check && ((v->diff_check % (diff_pqr*10)) == 0)) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with pgsql_query_rules version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD PGSQL QUERY RULES TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_pqr * 10));
				proxy_error("Cluster: detected a peer %s:%d with pgsql_query_rules version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD PGSQL QUERY RULES TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_pqr*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_conflict_pgsql_query_rules_share_epoch]->Increment();
			}
		} else {
			if (v->diff_check && (v->diff_check % (diff_pqr*10)) == 0) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with pgsql_query_rules version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD PGSQL QUERY RULES TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_pqr * 10));
				proxy_warning("Cluster: detected a peer %s:%d with pgsql_query_rules version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD PGSQL QUERY RULES TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_pqr*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_delayed_pgsql_query_rules_version_one]->Increment();
			}
		}
	}

	if (diff_mu_pgsql) {
		v = &checksums_values.pgsql_users;
		unsigned long long own_version = __sync_fetch_and_add(&GloVars.checksums_values.pgsql_users.version,0);
		unsigned long long own_epoch = __sync_fetch_and_add(&GloVars.checksums_values.pgsql_users.epoch,0);
		char* own_checksum = __sync_fetch_and_add(&GloVars.checksums_values.pgsql_users.checksum,0);
		const std::string v_exp_checksum { v->checksum };

		if (v->version > 1) {
			if ((own_version == 1) || (v->epoch > own_epoch)) {
				if (v->diff_check >= diff_mu_pgsql) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with pgsql_users version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					proxy_info("Cluster: detected a peer %s:%d with pgsql_users version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					GloProxyCluster->pull_pgsql_users_from_peer(v_exp_checksum, v->epoch);
				}
			}
			if ((v->epoch == own_epoch) && v->diff_check && ((v->diff_check % (diff_mu_pgsql*10)) == 0)) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with pgsql_users version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD PGSQL USERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_mu_pgsql * 10));
				proxy_error("Cluster: detected a peer %s:%d with pgsql_users version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD PGSQL USERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_mu_pgsql*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_conflict_pgsql_users_share_epoch]->Increment();
			}
		} else {
			if (v->diff_check && (v->diff_check % (diff_mu_pgsql*10)) == 0) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with pgsql_users version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD PGSQL USERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_mu_pgsql * 10));
				proxy_warning("Cluster: detected a peer %s:%d with pgsql_users version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD PGSQL USERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_mu_pgsql*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_delayed_pgsql_users_version_one]->Increment();
			}
		}
	}

	if (diff_ms_pgsql) {
		v = &checksums_values.pgsql_servers_v2;
		unsigned long long own_version = __sync_fetch_and_add(&GloVars.checksums_values.pgsql_servers_v2.version,0);
		unsigned long long own_epoch = __sync_fetch_and_add(&GloVars.checksums_values.pgsql_servers_v2.epoch,0);
		char* own_checksum = __sync_fetch_and_add(&GloVars.checksums_values.pgsql_servers_v2.checksum,0);
		const std::string v_exp_checksum { v->checksum };

		if (v->version > 1) {
			if ((own_version == 1) || (v->epoch > own_epoch)) {
				if (v->diff_check >= diff_ms_pgsql) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with pgsql_servers_v2 version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					proxy_info("Cluster: detected a peer %s:%d with pgsql_servers_v2 version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);

					pgsql_servers_v2_checksum_t pgsql_servers_v2_checksum{v_exp_checksum, static_cast<time_t>(v->epoch)};
					ProxySQL_Checksum_Value_2* runtime_pgsql_server_checksum = &checksums_values.pgsql_servers;
					runtime_pgsql_servers_checksum_t runtime_pgsql_servers_checksum{
						runtime_pgsql_server_checksum->checksum, static_cast<time_t>(runtime_pgsql_server_checksum->epoch)
					};
					GloProxyCluster->pull_pgsql_servers_v2_from_peer(pgsql_servers_v2_checksum, runtime_pgsql_servers_checksum, true);
				}
			}
			if ((v->epoch == own_epoch) && v->diff_check && ((v->diff_check % (diff_ms_pgsql*10)) == 0)) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with pgsql_servers_v2 version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD PGSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_ms_pgsql * 10));
				proxy_error("Cluster: detected a peer %s:%d with pgsql_servers_v2 version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD PGSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_ms_pgsql*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_conflict_pgsql_servers_share_epoch]->Increment();
			}
		} else {
			if (v->diff_check && (v->diff_check % (diff_ms_pgsql*10)) == 0) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with pgsql_servers_v2 version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD PGSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_ms_pgsql * 10));
				proxy_warning("Cluster: detected a peer %s:%d with pgsql_servers_v2 version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD PGSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_ms_pgsql*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_delayed_pgsql_servers_version_one]->Increment();
			}
		}
	}

	// IMPORTANT-NOTE: This action should ALWAYS be performed the last, since
	// the 'checksums_values' gets invalidated by 'pull_proxysql_servers_from_peer'.
	if (diff_ps) {
		v = &checksums_values.proxysql_servers;
		unsigned long long own_version = __sync_fetch_and_add(&GloVars.checksums_values.proxysql_servers.version,0);
		unsigned long long own_epoch = __sync_fetch_and_add(&GloVars.checksums_values.proxysql_servers.epoch,0);
		char* own_checksum = __sync_fetch_and_add(&GloVars.checksums_values.proxysql_servers.checksum,0);
		if (v->version > 1) {
			// Backup values: 'v' gets invalidated by 'pull_proxysql_servers_from_peer()'.
			unsigned long long v_epoch = v->epoch;
			unsigned long long v_version = v->version;
			unsigned int v_diff_check = v->diff_check;
			const string v_exp_checksum { v->checksum };

			if ((own_version == 1) || (v->epoch > own_epoch)) {
				if (v->diff_check >= diff_ps) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with proxysql_servers version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					proxy_info("Cluster: detected a peer %s:%d with proxysql_servers version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. Proceeding with remote sync\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch);
					GloProxyCluster->pull_proxysql_servers_from_peer(v_exp_checksum, v->epoch);
				}
			}
			if ((v_epoch == own_epoch) && v_diff_check && ((v_diff_check % (diff_ps*10)) == 0)) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with proxysql_servers version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD PROXYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v_version, v_epoch, v_diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_ps * 10));
				proxy_error("Cluster: detected a peer %s:%d with proxysql_servers version %llu, epoch %llu, diff_check %u, checksum %s. Own version: %llu, epoch: %llu, checksum %s. Sync conflict, epoch times are EQUAL, can't determine which server holds the latest config, we won't sync. This message will be repeated every %u checks until LOAD PROXYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v_version, v_epoch, v_diff_check, v->checksum, own_version, own_epoch, own_checksum, (diff_ps*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_conflict_proxysql_servers_share_epoch]->Increment();
			}
		} else {
			if (v->diff_check && (v->diff_check % (diff_ps*10)) == 0) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with proxysql_servers version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD PROXYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_ps * 10));
				proxy_warning("Cluster: detected a peer %s:%d with proxysql_servers version %llu, epoch %llu, diff_check %u. Own version: %llu, epoch: %llu. diff_check is increasing, but version 1 doesn't allow sync. This message will be repeated every %u checks until LOAD PROXYSQL SERVERS TO RUNTIME is executed on candidate master.\n", hostname, port, v->version, v->epoch, v->diff_check, own_version, own_epoch, (diff_ps*10));
				GloProxyCluster->metrics.p_counter_array[p_cluster_counter::sync_delayed_proxysql_servers_version_one]->Increment();
			}
		}
	}

}

/**
 * @brief Computes the checksum from a MySQL resultset in the same we already do in 'SQLite3_result::raw_checksum'.
 * @details For each received column computing the field length via 'strlen' is required, this is because we
 *  hardcode the fields length in 'MySQL_Session::SQLite3_to_MySQL'.
 * @param resultset The resulset which checksum needs to be computed.
 * @return The hash resulting from the checksum computation.
 */
uint64_t mysql_raw_checksum(MYSQL_RES* resultset) {
	if (resultset == nullptr) { return 0; }

	uint64_t num_rows = mysql_num_rows(resultset);
	if (num_rows == 0) { return 0; }

	uint32_t num_fields = mysql_num_fields(resultset);
	SpookyHash myhash {};
	myhash.Init(19, 3);

	while (MYSQL_ROW row = mysql_fetch_row(resultset)) {
		for (uint32_t i = 0; i < num_fields; i++) {
			if (row[i]) {
				// computing 'strlen' is required see @details
				myhash.Update(row[i], strlen(row[i]));
			} else {
				myhash.Update("", 0);
			}
		}
	}

	// restore the initial resulset index
	mysql_data_seek(resultset, 0);

	uint64_t res_hash = 0, hash2 = 0;
	myhash.Final(&res_hash, &hash2);

	return res_hash;
}

/**
 * @brief Pulls MySQL query rules configuration from a cluster peer node.
 *
 * This function fetches MySQL query rules from a peer ProxySQL instance when the peer's
 * checksum differs from the local checksum and the difference exceeds the configured
 * threshold (cluster_mysql_query_rules_diffs_before_sync). It retrieves both regular query
 * rules and fast routing rules.
 *
 * The function performs the following steps:
 * 1. Identifies the optimal peer to sync from using get_peer_to_sync_mysql_query_rules()
 * 2. Establishes a MySQL connection to the peer's admin interface
 * 3. Executes CLUSTER_QUERY_MYSQL_QUERY_RULES and CLUSTER_QUERY_MYSQL_QUERY_RULES_FAST_ROUTING
 * 4. Computes checksums for the fetched data
 * 5. Validates checksums match the expected values
 * 6. Loads the query rules to runtime via load_mysql_query_rules_to_runtime()
 * 7. Optionally saves configuration to disk if cluster_mysql_query_rules_save_to_disk is enabled
 *
 * @param expected_checksum The expected checksum of the query rules on the peer
 * @param epoch The epoch timestamp of the query rules on the peer
 *
 * @note This function is thread-safe and requires the update_mysql_query_rules_mutex to be held
 * @note The function will sleep(1) if the fetch operation fails to prevent busy loops
 * @see get_peer_to_sync_mysql_query_rules()
 * @see CLUSTER_QUERY_MYSQL_QUERY_RULES
 * @see CLUSTER_QUERY_MYSQL_QUERY_RULES_FAST_ROUTING
 * @see load_mysql_query_rules_to_runtime()
 */
void ProxySQL_Cluster::pull_mysql_query_rules_from_peer(const string& expected_checksum, const time_t epoch) {
	char * hostname = NULL;
	char * ip_address = NULL;
	uint16_t port = 0;
	bool fetch_failed = false;
	pthread_mutex_lock(&GloProxyCluster->update_mysql_query_rules_mutex);
	nodes.get_peer_to_sync_mysql_query_rules(&hostname, &port, &ip_address);
	if (hostname) {
		cluster_creds_t creds {};

		MYSQL *conn = mysql_init(NULL);
		if (conn==NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_mysql_query_rules_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Query Rules from peer %s:%d started. Expected checksum: %s\n", hostname, port, expected_checksum.c_str());
			proxy_info("Cluster: Fetching MySQL Query Rules from peer %s:%d started. Expected checksum: %s\n", hostname, port, expected_checksum.c_str());
			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);
			if (rc_conn) {
				MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

				MYSQL_RES *result1 = NULL;
				MYSQL_RES *result2 = NULL;
				//rc_query = mysql_query(conn,"SELECT rule_id, username, schemaname, flagIN, client_addr, proxy_addr, proxy_port, digest, match_digest, match_pattern, negate_match_pattern, re_modifiers, flagOUT, replace_pattern, destination_hostgroup, cache_ttl, cache_empty_result, cache_timeout, reconnect, timeout, retries, delay, next_query_flagIN, mirror_flagOUT, mirror_hostgroup, error_msg, ok_msg, sticky_conn, multiplex, gtid_from_hostgroup, log, apply, attributes, comment FROM runtime_mysql_query_rules");
				int rc_query = mysql_query(conn,CLUSTER_QUERY_MYSQL_QUERY_RULES);
				if ( rc_query == 0 ) {
					result1 = mysql_store_result(conn);
					rc_query = mysql_query(conn,CLUSTER_QUERY_MYSQL_QUERY_RULES_FAST_ROUTING);
					if ( rc_query == 0) {
						result2 = mysql_store_result(conn);
					}
					if (rc_query == 0 && (
						!peer_resultset_ok(result1, 34, CLUSTER_QUERY_MYSQL_QUERY_RULES, hostname, port, { 0, 3, 10, 31, 32 }) ||
						!peer_resultset_ok(result2, 5, CLUSTER_QUERY_MYSQL_QUERY_RULES_FAST_ROUTING, hostname, port))) {
						metrics.p_counter_array[p_cluster_counter::pulled_mysql_query_rules_failure]->Increment();
						fetch_failed = true;
					} else if ( rc_query == 0) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Query Rules from peer %s:%d completed\n", hostname, port);
						proxy_info("Cluster: Fetching MySQL Query Rules from peer %s:%d completed\n", hostname, port);

						std::unique_ptr<SQLite3_result> SQLite3_query_rules_resultset { get_SQLite3_resulset(result1) };
						std::unique_ptr<SQLite3_result> SQLite3_query_rules_fast_routing_resultset { get_SQLite3_resulset(result2) };

						const uint64_t query_rules_hash =
							SQLite3_query_rules_resultset->raw_checksum() + SQLite3_query_rules_fast_routing_resultset->raw_checksum();
						const string computed_checksum { get_checksum_from_hash(query_rules_hash) };
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Computed checksum for MySQL Query Rules from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());
						proxy_info("Cluster: Computed checksum for MySQL Query Rules from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());

						if (expected_checksum == computed_checksum) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading to runtime MySQL Query Rules from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: Loading to runtime MySQL Query Rules from peer %s:%d\n", hostname, port);
						proxysql_admin_global_sql_lock(GloAdmin->sql_query_global_mutex);
						//GloAdmin->admindb->execute("PRAGMA quick_check");
						GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_QUERY_RULES);
						GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_QUERY_RULES_FAST_ROUTING);
						MYSQL_ROW row;
						char *q = (char *)"INSERT INTO mysql_query_rules (rule_id, active, username, schemaname, flagIN, client_addr, proxy_addr, proxy_port, digest, match_digest, match_pattern, negate_match_pattern, re_modifiers, flagOUT, replace_pattern, destination_hostgroup, cache_ttl, cache_empty_result, cache_timeout, reconnect, timeout, retries, delay, next_query_flagIN, mirror_flagOUT, mirror_hostgroup, error_msg, ok_msg, sticky_conn, multiplex, gtid_from_hostgroup, log, apply, attributes, comment) VALUES (?1 , ?2 , ?3 , ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35)";
						auto [rc1, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
						ASSERT_SQLITE_OK(rc1, GloAdmin->admindb);
						sqlite3_stmt *statement1 = statement1_unique.get();
						int rc;
						GloAdmin->admindb->execute("BEGIN TRANSACTION");
						while ((row = mysql_fetch_row(result1))) {
							rc=(*proxy_sqlite3_bind_int64)(statement1, 1, atoll(row[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // rule_id
							rc=(*proxy_sqlite3_bind_int64)(statement1, 2, 1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // active
							rc=(*proxy_sqlite3_bind_text)(statement1, 3, row[1], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // username
							rc=(*proxy_sqlite3_bind_text)(statement1, 4, row[2], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // schemaname
							rc=(*proxy_sqlite3_bind_text)(statement1, 5, row[3], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // flagIN
							rc=(*proxy_sqlite3_bind_text)(statement1, 6, row[4], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // client_addr
							rc=(*proxy_sqlite3_bind_text)(statement1, 7, row[5], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // proxy_addr
							rc=(*proxy_sqlite3_bind_text)(statement1, 8, row[6], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // proxy_port
							rc=(*proxy_sqlite3_bind_text)(statement1, 9, row[7], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // digest
							rc=(*proxy_sqlite3_bind_text)(statement1, 10, row[8], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // match_digest
							rc=(*proxy_sqlite3_bind_text)(statement1, 11, row[9], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // match_pattern
							rc=(*proxy_sqlite3_bind_text)(statement1, 12, row[10], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // negate_match_pattern
							rc=(*proxy_sqlite3_bind_text)(statement1, 13, row[11], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // re_modifiers
							rc=(*proxy_sqlite3_bind_text)(statement1, 14, row[12], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // flagOUT
							rc=(*proxy_sqlite3_bind_text)(statement1, 15, row[13], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // replace_pattern
							rc=(*proxy_sqlite3_bind_text)(statement1, 16, row[14], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // destination_hostgroup
							rc=(*proxy_sqlite3_bind_text)(statement1, 17, row[15], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // cache_ttl
							rc=(*proxy_sqlite3_bind_text)(statement1, 18, row[16], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // cache_empty_result
							rc=(*proxy_sqlite3_bind_text)(statement1, 19, row[17], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // cache_timeout
							rc=(*proxy_sqlite3_bind_text)(statement1, 20, row[18], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // reconnect
							rc=(*proxy_sqlite3_bind_text)(statement1, 21, row[19], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // timeout
							rc=(*proxy_sqlite3_bind_text)(statement1, 22, row[20], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // retries
							rc=(*proxy_sqlite3_bind_text)(statement1, 23, row[21], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // delay
							rc=(*proxy_sqlite3_bind_text)(statement1, 24, row[22], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // next_query_flagIN
							rc=(*proxy_sqlite3_bind_text)(statement1, 25, row[23], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // mirror_flagOUT
							rc=(*proxy_sqlite3_bind_text)(statement1, 26, row[24], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // mirror_hostgroup
							rc=(*proxy_sqlite3_bind_text)(statement1, 27, row[25], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // error_msg
							rc=(*proxy_sqlite3_bind_text)(statement1, 28, row[26], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // OK_msg
							rc=(*proxy_sqlite3_bind_text)(statement1, 29, row[27], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // sticky_conn
							rc=(*proxy_sqlite3_bind_text)(statement1, 30, row[28], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // multiplex
							rc=(*proxy_sqlite3_bind_text)(statement1, 31, row[29], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // gtid_from_hostgroup
							rc=(*proxy_sqlite3_bind_text)(statement1, 32, row[30], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // log
							rc=(*proxy_sqlite3_bind_text)(statement1, 33, row[31], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // apply
							rc=(*proxy_sqlite3_bind_text)(statement1, 34, row[32], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // attributes
							rc=(*proxy_sqlite3_bind_text)(statement1, 35, row[33], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // comment
							SAFE_SQLITE3_STEP2(statement1);
							rc=(*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
							rc=(*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
						}
						// RAII auto-finalizes statement1
						GloAdmin->admindb->execute("COMMIT");


						std::string query32frs = "INSERT INTO mysql_query_rules_fast_routing(username, schemaname, flagIN, destination_hostgroup, comment) VALUES " + generate_multi_rows_query(32,5);
						char *q1fr = (char *)"INSERT INTO mysql_query_rules_fast_routing(username, schemaname, flagIN, destination_hostgroup, comment) VALUES (?1, ?2, ?3, ?4, ?5)";
						char *q32fr = (char *)query32frs.c_str();
						auto [rc2, statement1fr_unique] = GloAdmin->admindb->prepare_v2(q1fr);
						ASSERT_SQLITE_OK(rc2, GloAdmin->admindb);
						auto [rc3, statement32fr_unique] = GloAdmin->admindb->prepare_v2(q32fr);
						ASSERT_SQLITE_OK(rc3, GloAdmin->admindb);
						sqlite3_stmt *statement1fr = statement1fr_unique.get();
						sqlite3_stmt *statement32fr = statement32fr_unique.get();
						int row_idx=0;
						int max_bulk_row_idx=mysql_num_rows(result2)/32;
						max_bulk_row_idx=max_bulk_row_idx*32;
						GloAdmin->admindb->execute("BEGIN TRANSACTION");
						while ((row = mysql_fetch_row(result2))) {
							int idx=row_idx%32;
							if (row_idx<max_bulk_row_idx) { // bulk
								rc=(*proxy_sqlite3_bind_text)(statement32fr, (idx*5)+1, row[0], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // username
								rc=(*proxy_sqlite3_bind_text)(statement32fr, (idx*5)+2, row[1], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // schemaname
								rc=(*proxy_sqlite3_bind_int64)(statement32fr, (idx*5)+3, atoll(row[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // flagIN
								rc=(*proxy_sqlite3_bind_int64)(statement32fr, (idx*5)+4, atoll(row[3])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // destination_hostgroup
								rc=(*proxy_sqlite3_bind_text)(statement32fr, (idx*5)+5, row[4], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // comment
								if (idx==31) {
									SAFE_SQLITE3_STEP2(statement32fr);
									rc=(*proxy_sqlite3_clear_bindings)(statement32fr); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc=(*proxy_sqlite3_reset)(statement32fr); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								}
							} else { // single row
								rc=(*proxy_sqlite3_bind_text)(statement1fr, 1, row[0], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // username
								rc=(*proxy_sqlite3_bind_text)(statement1fr, 2, row[1], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // schemaname
								rc=(*proxy_sqlite3_bind_int64)(statement1fr, 3, atoll(row[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // flagIN
								rc=(*proxy_sqlite3_bind_int64)(statement1fr, 4, atoll(row[3])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // destination_hostgroup
								rc=(*proxy_sqlite3_bind_text)(statement1fr, 5, row[4], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // comment
								SAFE_SQLITE3_STEP2(statement1fr);
								rc=(*proxy_sqlite3_clear_bindings)(statement1fr); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								rc=(*proxy_sqlite3_reset)(statement1fr); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
							}
							row_idx++;
						}
						// RAII auto-finalizes statement1fr and statement32fr
						//GloAdmin->admindb->execute("PRAGMA integrity_check");
						GloAdmin->admindb->execute("COMMIT");

						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading MySQL Query Rules to Runtime from peer %s:%d\n", hostname, port);
						// We release the ownership of the memory for 'SQLite3' resultsets here since now it's no longer
						// our responsability to free the memory, they should be directly passed to the 'Query Processor'
						GloAdmin->load_mysql_query_rules_to_runtime(
							SQLite3_query_rules_resultset.release(), SQLite3_query_rules_fast_routing_resultset.release(), expected_checksum, epoch
						);
						if (GloProxyCluster->cluster_mysql_query_rules_save_to_disk == true) {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk MySQL Query Rules from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: Saving to disk MySQL Query Rules from peer %s:%d\n", hostname, port);
							GloAdmin->flush_GENERIC__from_to("mysql_query_rules", "memory_to_disk");
						} else {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "NOT saving to disk MySQL Query Rules from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: NOT saving to disk MySQL Query Rules from peer %s:%d\n", hostname, port);
						}
						proxysql_admin_global_sql_unlock(GloAdmin->sql_query_global_mutex);
						metrics.p_counter_array[p_cluster_counter::pulled_mysql_query_rules_success]->Increment();

						} else {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Query Rules from peer %s:%d failed because of mismatching checksum. Expected: %s , Computed: %s\n",
								hostname, port, expected_checksum.c_str(), computed_checksum.c_str());
							proxy_info(
								"Cluster: Fetching MySQL Query Rules from peer %s:%d failed because of mismatching checksum. Expected: %s , Computed: %s\n",
								hostname, port, expected_checksum.c_str(), computed_checksum.c_str()
							);
							metrics.p_counter_array[p_cluster_counter::pulled_mysql_query_rules_failure]->Increment();
							fetch_failed = true;
						}
					} else {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Query Rules from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
						proxy_info("Cluster: Fetching MySQL Query Rules from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
						metrics.p_counter_array[p_cluster_counter::pulled_mysql_query_rules_failure]->Increment();
						fetch_failed = true;
					}
				} else {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Query Rules from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
					proxy_info("Cluster: Fetching MySQL Query Rules from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
					metrics.p_counter_array[p_cluster_counter::pulled_mysql_query_rules_failure]->Increment();
					fetch_failed = true;
				}
				if (result1) {
					mysql_free_result(result1);
				}
				if (result2) {
					mysql_free_result(result2);
				}
			} else {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Query Rules from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching MySQL Query Rules from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_mysql_query_rules_failure]->Increment();
				fetch_failed = true;
			}
		}
__exit_pull_mysql_query_rules_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (ip_address)
			free(ip_address);
	} else {
		proxy_info("No hostname found\n");
	}
	pthread_mutex_unlock(&GloProxyCluster->update_mysql_query_rules_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

uint64_t get_mysql_users_checksum(
	MYSQL_RES* resultset, MYSQL_RES* ldap_resultset, unique_ptr<SQLite3_result>& all_users
) {
	uint64_t raw_users_checksum = GloMyAuth->get_runtime_checksum(resultset, all_users);

	if (GloMyLdapAuth) {
		raw_users_checksum += mysql_raw_checksum(ldap_resultset);
	}

	return raw_users_checksum;
}

uint64_t get_pgsql_users_checksum(MYSQL_RES* resultset, unique_ptr<SQLite3_result>& all_users) {
	return GloPgAuth->get_runtime_checksum(resultset, all_users);
}

void update_mysql_users(MYSQL_RES* result) {
	GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_USERS);
	char* q = (char *)"INSERT INTO mysql_users (username, password, active, use_ssl, default_hostgroup, default_schema,"
		" schema_locked, transaction_persistent, fast_forward, backend, frontend, max_connections, attributes, comment)"
		" VALUES (?1 , ?2 , ?3 , ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)";

	auto [rc1, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
	ASSERT_SQLITE_OK(rc1, GloAdmin->admindb);
	sqlite3_stmt *statement1 = statement1_unique.get();
	int rc;

	while (MYSQL_ROW row = mysql_fetch_row(result)) {
		rc=(*proxy_sqlite3_bind_text)(statement1, 1, row[0], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // username
		rc=(*proxy_sqlite3_bind_text)(statement1, 2, row[1], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // password
		rc=(*proxy_sqlite3_bind_int64)(statement1, 3, 1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // active
		rc=(*proxy_sqlite3_bind_int64)(statement1, 4, atoll(row[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // use_ssl
		rc=(*proxy_sqlite3_bind_int64)(statement1, 5, atoll(row[3])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // default_hostgroup
		rc=(*proxy_sqlite3_bind_text)(statement1, 6, row[4], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // default_schema
		rc=(*proxy_sqlite3_bind_int64)(statement1, 7, atoll(row[5])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // schema_locked
		rc=(*proxy_sqlite3_bind_int64)(statement1, 8, atoll(row[6])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // transaction_persistent
		rc=(*proxy_sqlite3_bind_int64)(statement1, 9, atoll(row[7])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // fast_forward
		rc=(*proxy_sqlite3_bind_int64)(statement1, 10, atoll(row[8])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // backend
		rc=(*proxy_sqlite3_bind_int64)(statement1, 11, atoll(row[9])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // frontend
		rc=(*proxy_sqlite3_bind_int64)(statement1, 12, atoll(row[10])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // max_connection
		rc=(*proxy_sqlite3_bind_text)(statement1, 13, row[11], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // attributes
		rc=(*proxy_sqlite3_bind_text)(statement1, 14, row[12], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // comment

		SAFE_SQLITE3_STEP2(statement1);
		rc=(*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc=(*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
	}
	// RAII auto-finalizes statement1 (fixes memory leak)
}

void update_pgsql_users(MYSQL_RES* result) {
	GloAdmin->admindb->execute("DELETE FROM pgsql_users");
	char* q = (char*)"INSERT INTO pgsql_users (username, password, active, use_ssl, default_hostgroup,"
		" transaction_persistent, fast_forward, backend, frontend, max_connections, attributes, comment)"
		" VALUES (?1 , ?2 , ?3 , ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";

	auto [rc1, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
	ASSERT_SQLITE_OK(rc1, GloAdmin->admindb);
	sqlite3_stmt* statement1 = statement1_unique.get();
	int rc;

	while (MYSQL_ROW row = mysql_fetch_row(result)) {
	rc = (*proxy_sqlite3_bind_text)(statement1, 1, row[0] ? row[0] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // username
	rc = (*proxy_sqlite3_bind_text)(statement1, 2, row[1] ? row[1] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // password
		rc = (*proxy_sqlite3_bind_int64)(statement1, 3, 1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // active
	rc = (*proxy_sqlite3_bind_int64)(statement1, 4, row[2] ? atoll(row[2]) : 0); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // use_ssl
	rc = (*proxy_sqlite3_bind_int64)(statement1, 5, row[3] ? atoll(row[3]) : 0); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // default_hostgroup
	rc = (*proxy_sqlite3_bind_int64)(statement1, 6, row[4] ? atoll(row[4]) : 0); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // transaction_persistent
	rc = (*proxy_sqlite3_bind_int64)(statement1, 7, row[5] ? atoll(row[5]) : 0); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // fast_forward
	rc = (*proxy_sqlite3_bind_int64)(statement1, 8, row[6] ? atoll(row[6]) : 0); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // backend
	rc = (*proxy_sqlite3_bind_int64)(statement1, 9, row[7] ? atoll(row[7]) : 0); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // frontend
	rc = (*proxy_sqlite3_bind_int64)(statement1, 10, row[8] ? atoll(row[8]) : 0); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // max_connections
	rc = (*proxy_sqlite3_bind_text)(statement1, 11, row[9] ? row[9] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // attributes
	rc = (*proxy_sqlite3_bind_text)(statement1, 12, row[10] ? row[10] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // comment

		SAFE_SQLITE3_STEP2(statement1);
		rc = (*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
	}
}

void update_pgsql_servers(SQLite3_result* resultset) {
	GloAdmin->admindb->execute(SQLQueries::DELETE_PGSQL_SERVERS);
	if (resultset == nullptr) {
		return;
	}

	const char* q =
		"INSERT INTO pgsql_servers (hostgroup_id, hostname, port, status, weight, compression, max_connections,"
		" max_replication_lag, use_ssl, max_latency_ms, comment)"
		" VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)";

	auto [rc1, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
	ASSERT_SQLITE_OK(rc1, GloAdmin->admindb);
	sqlite3_stmt* statement1 = statement1_unique.get();
	int rc;

	for (auto* row : resultset->rows) {
		rc = (*proxy_sqlite3_bind_int64)(statement1, 1, atoll(row->fields[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 2, row->fields[1] ? row->fields[1] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 3, atoll(row->fields[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 4, row->fields[3] ? row->fields[3] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 5, atoll(row->fields[4])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 6, atoll(row->fields[5])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 7, atoll(row->fields[6])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 8, atoll(row->fields[7])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 9, atoll(row->fields[8])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 10, atoll(row->fields[9])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 11, row->fields[10] ? row->fields[10] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);

		SAFE_SQLITE3_STEP2(statement1);
		rc = (*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
	}
}

void update_pgsql_replication_hostgroups(SQLite3_result* resultset) {
	GloAdmin->admindb->execute(SQLQueries::DELETE_PGSQL_REPLICATION_HOSTGROUPS);
	if (resultset == nullptr) {
		return;
	}

	const char* q =
		"INSERT INTO pgsql_replication_hostgroups (writer_hostgroup, reader_hostgroup, check_type, comment)"
		" VALUES (?1, ?2, ?3, ?4)";

	auto [rc1, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
	ASSERT_SQLITE_OK(rc1, GloAdmin->admindb);
	sqlite3_stmt* statement1 = statement1_unique.get();
	int rc;

	for (auto* row : resultset->rows) {
		rc = (*proxy_sqlite3_bind_int64)(statement1, 1, atoll(row->fields[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 2, atoll(row->fields[1])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 3, row->fields[2] ? row->fields[2] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 4, row->fields[3] ? row->fields[3] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);

		SAFE_SQLITE3_STEP2(statement1);
		rc = (*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
	}
}

void update_pgsql_hostgroup_attributes(SQLite3_result* resultset) {
	GloAdmin->admindb->execute(SQLQueries::DELETE_PGSQL_HOSTGROUP_ATTRIBUTES);
	if (resultset == nullptr) {
		return;
	}

	const char* q =
		"INSERT INTO pgsql_hostgroup_attributes ("
			"hostgroup_id, max_num_online_servers, autocommit, free_connections_pct, init_connect, multiplex,"
			" connection_warming, throttle_connections_per_sec, ignore_session_variables, hostgroup_settings,"
			" servers_defaults, comment"
		") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";

	auto [rc1, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
	ASSERT_SQLITE_OK(rc1, GloAdmin->admindb);
	sqlite3_stmt* statement1 = statement1_unique.get();
	int rc;

	for (auto* row : resultset->rows) {
		rc = (*proxy_sqlite3_bind_int64)(statement1, 1, atoll(row->fields[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 2, atoll(row->fields[1])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 3, atoll(row->fields[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 4, atoll(row->fields[3])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 5, row->fields[4] ? row->fields[4] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 6, atoll(row->fields[5])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 7, atoll(row->fields[6])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 8, atoll(row->fields[7])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 9, row->fields[8] ? row->fields[8] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 10, row->fields[9] ? row->fields[9] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 11, row->fields[10] ? row->fields[10] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 12, row->fields[11] ? row->fields[11] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);

		SAFE_SQLITE3_STEP2(statement1);
		rc = (*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
	}
}

void update_pgsql_servers_ssl_params(SQLite3_result* resultset) {
	GloAdmin->admindb->execute("DELETE FROM pgsql_servers_ssl_params");
	if (resultset == nullptr) return;
	const char* q = "INSERT INTO pgsql_servers_ssl_params (hostname, port, username, ssl_ca, ssl_cert, ssl_key, ssl_crl, ssl_crlpath, ssl_protocol_version_range, comment) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)";
	auto [rc1, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
	ASSERT_SQLITE_OK(rc1, GloAdmin->admindb);
	sqlite3_stmt* statement1 = statement1_unique.get();
	int rc;
	for (auto* row : resultset->rows) {
		rc = (*proxy_sqlite3_bind_text)(statement1, 1, row->fields[0] ? row->fields[0] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_int64)(statement1, 2, atoll(row->fields[1])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 3, row->fields[2] ? row->fields[2] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 4, row->fields[3] ? row->fields[3] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 5, row->fields[4] ? row->fields[4] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 6, row->fields[5] ? row->fields[5] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 7, row->fields[6] ? row->fields[6] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 8, row->fields[7] ? row->fields[7] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 9, row->fields[8] ? row->fields[8] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_bind_text)(statement1, 10, row->fields[9] ? row->fields[9] : "", -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		SAFE_SQLITE3_STEP2(statement1);
		rc = (*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc = (*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
	}
}

void update_ldap_mappings(MYSQL_RES* result) {
	GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_LDAP_MAPPING);
	char* q = const_cast<char*>(
		"INSERT INTO mysql_ldap_mapping (priority, frontend_entity, backend_entity, comment)"
		" VALUES (?1 , ?2 , ?3 , ?4)"
	);

	auto [rc1, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
	ASSERT_SQLITE_OK(rc1, GloAdmin->admindb);
	sqlite3_stmt *statement1 = statement1_unique.get();
	int rc;

	while (MYSQL_ROW row = mysql_fetch_row(result)) {
		rc=(*proxy_sqlite3_bind_int64)(statement1, 1, atoll(row[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // priority
		rc=(*proxy_sqlite3_bind_text)(statement1, 2, row[1], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // frontend_entity
		rc=(*proxy_sqlite3_bind_text)(statement1, 3, row[2], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // backend_entity
		rc=(*proxy_sqlite3_bind_text)(statement1, 4, row[3], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // comment

		SAFE_SQLITE3_STEP2(statement1);
		rc=(*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
		rc=(*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
	}
	// RAII auto-finalizes statement1 (fixes memory leak)
}

void ProxySQL_Cluster::pull_mysql_users_from_peer(const string& expected_checksum, const time_t epoch) {
	char * hostname = NULL;
	char * ip_address = NULL;
	uint16_t port = 0;
	bool fetch_failed = false;
	pthread_mutex_lock(&GloProxyCluster->update_mysql_users_mutex);
	nodes.get_peer_to_sync_mysql_users(&hostname, &port, &ip_address);
	if (hostname) {
		cluster_creds_t creds {};

		MYSQL *conn = mysql_init(NULL);
		if (conn==NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_mysql_users_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Users from peer %s:%d started. Expected checksum: %s\n", hostname, port, expected_checksum.c_str());
			proxy_info("Cluster: Fetching MySQL Users from peer %s:%d started. Expected checksum: %s\n", hostname, port, expected_checksum.c_str());

			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);
			if (rc_conn == nullptr) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Users from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching MySQL Users from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_mysql_users_failure]->Increment();
				fetch_failed = true;

				if (GloMyLdapAuth) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching LDAP Mappings from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
					proxy_info("Cluster: Fetching LDAP Mappings from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
					metrics.p_counter_array[p_cluster_counter::pulled_mysql_ldap_mapping_failure]->Increment();
					fetch_failed = true;
				}

				goto __exit_pull_mysql_users_from_peer;
			}

			MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

			int rc_query = mysql_query(conn, CLUSTER_QUERY_MYSQL_USERS);
			if (rc_query == 0) {
				MYSQL_RES* mysql_users_result = mysql_store_result(conn);
				MYSQL_RES* ldap_mapping_result = nullptr;

				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Users from peer %s:%d completed\n", hostname, port);
				proxy_info("Cluster: Fetching MySQL Users from peer %s:%d completed\n", hostname, port);

				if (GloMyLdapAuth) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching LDAP Mappings from peer %s:%d.\n", hostname, port);
					proxy_info("Cluster: Fetching LDAP Mappings from peer %s:%d.\n", hostname, port);

					rc_query = mysql_query(
						conn, "SELECT priority, frontend_entity, backend_entity, comment FROM mysql_ldap_mapping ORDER BY priority"
					);

					if (rc_query == 0) {
						ldap_mapping_result = mysql_store_result(conn);
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching LDAP Mappings from peer %s:%d completed\n", hostname, port);
						proxy_info("Cluster: Fetching LDAP Mappings from peer %s:%d completed\n", hostname, port);
					} else {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching LDAP Mappings from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
						proxy_info("Cluster: Fetching LDAP Mappings from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
						metrics.p_counter_array[p_cluster_counter::pulled_mysql_ldap_mapping_failure]->Increment();
						fetch_failed = true;
					}
				}

				if (!peer_resultset_ok(mysql_users_result, 13, CLUSTER_QUERY_MYSQL_USERS, hostname, port, { 0, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12 }) ||
					(GloMyLdapAuth && (rc_query != 0 || !peer_resultset_ok(ldap_mapping_result, 4, "mysql_ldap_mapping", hostname, port)))) {
					mysql_free_result(mysql_users_result);
					mysql_free_result(ldap_mapping_result);
					metrics.p_counter_array[p_cluster_counter::pulled_mysql_users_failure]->Increment();
					fetch_failed = true;
					goto __exit_pull_mysql_users_from_peer;
				}

				unique_ptr<SQLite3_result> mysql_users_resultset { nullptr };
				const uint64_t users_raw_checksum =
					get_mysql_users_checksum(mysql_users_result, ldap_mapping_result, mysql_users_resultset);
				const string computed_checksum { get_checksum_from_hash(users_raw_checksum) };
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Computed checksum for MySQL Users from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());
				proxy_info("Cluster: Computed checksum for MySQL Users from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());

				if (expected_checksum == computed_checksum) {
					update_mysql_users(mysql_users_result);
					mysql_free_result(mysql_users_result);

					if (GloMyLdapAuth) {
						update_ldap_mappings(ldap_mapping_result);
						mysql_free_result(ldap_mapping_result);
					}

					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading to runtime MySQL Users from peer %s:%d\n", hostname, port);
					proxy_info("Cluster: Loading to runtime MySQL Users from peer %s:%d\n", hostname, port);
					if (GloMyLdapAuth) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading to runtime LDAP Mappings from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: Loading to runtime LDAP Mappings from peer %s:%d\n", hostname, port);
					}

					GloAdmin->init_users(std::move(mysql_users_resultset), expected_checksum, epoch);
					if (GloProxyCluster->cluster_mysql_users_save_to_disk == true) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk MySQL Users from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: Saving to disk MySQL Users from peer %s:%d\n", hostname, port);
						if (GloMyLdapAuth) {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk LDAP Mappings from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: Saving to disk LDAP Mappings from peer %s:%d\n", hostname, port);
						}

						GloAdmin->flush_mysql_users__from_memory_to_disk();
					} else {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "NOT saving to disk MySQL Users from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: NOT saving to disk MySQL Users from peer %s:%d\n", hostname, port);
						if (GloMyLdapAuth) {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "NOT Saving to disk LDAP Mappings from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: NOT Saving to disk LDAP Mappings from peer %s:%d\n", hostname, port);
						}
					}

					metrics.p_counter_array[p_cluster_counter::pulled_mysql_users_success]->Increment();

					if (GloMyLdapAuth) {
						metrics.p_counter_array[p_cluster_counter::pulled_mysql_ldap_mapping_success]->Increment();
					}
				} else {
					if (mysql_users_result) {
						mysql_free_result(mysql_users_result);
					}
					if (ldap_mapping_result) {
						mysql_free_result(ldap_mapping_result);
					}

					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Users from peer %s:%d failed: Checksum changed from %s to %s\n",
						hostname, port, expected_checksum.c_str(), computed_checksum.c_str());
					proxy_info(
						"Cluster: Fetching MySQL Users from peer %s:%d failed: Checksum changed from %s to %s\n",
						hostname, port, expected_checksum.c_str(), computed_checksum.c_str()
					);
					metrics.p_counter_array[p_cluster_counter::pulled_mysql_users_failure]->Increment();
					fetch_failed = true;

					if (GloMyLdapAuth) {
						metrics.p_counter_array[p_cluster_counter::pulled_mysql_ldap_mapping_failure]->Increment();
					}
				}
			} else {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Users from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching MySQL Users from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_mysql_users_failure]->Increment();
				fetch_failed = true;

				if (GloMyLdapAuth) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching LDAP Mappings from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
					proxy_info("Cluster: Fetching LDAP Mappings from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
					metrics.p_counter_array[p_cluster_counter::pulled_mysql_ldap_mapping_failure]->Increment();
				}
			}
		}
__exit_pull_mysql_users_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (ip_address)
			free(ip_address);
	}
	pthread_mutex_unlock(&GloProxyCluster->update_mysql_users_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

/**
 * @brief Makes a query with the supplied connection and stores the result in the
 *  'MYSQL_RES' passed as a parameter.
 *
 * @param conn The MYSQL connectionn in which to perform the queries.
 * @param f_query A struct holding the query, three messages and the counters to update
 *  case of success, and in case of error:
 *   1. Message to display before performing the query.
 *   2. Message to display when the operation is complete.
 *   3. Message to display in case the query fails to be executed.
 * @param result The result of the executed query.
 * @return int The errno in case fo the query execution not being successful,
 *  zero otherwise.
 */
int ProxySQL_Cluster::fetch_and_store(MYSQL* conn, const fetch_query& f_query, MYSQL_RES** result) {
	const auto& msgs = f_query.msgs;
	const auto& query = f_query.query;

	// report operation to be performed
	if (!msgs[0].empty()) {
		proxy_info("%s", msgs[0].c_str());
	}

	int query_res = mysql_query(conn, query);

	if (query_res == 0) {
		*result = mysql_store_result(conn);
		query_res = mysql_errno(conn);
	} else {
		// report error
		if (!msgs[2].empty()) {
			std::string f_err = msgs[2] + mysql_error(conn);
			proxy_info("%s", f_err.c_str());
		}
		if (f_query.failure_counter != p_cluster_counter::metric(-1)) {
			metrics.p_counter_array[f_query.failure_counter]->Increment();
		}
	}

	// report finish msg
	if (query_res == 0 && !msgs[1].empty()) {
		proxy_info("%s", msgs[1].c_str());
	}

	if (query_res == 0 && f_query.success_counter != p_cluster_counter::metric(-1)) {
		metrics.p_counter_array[f_query.success_counter]->Increment();
	}

	return query_res;
}

/**
 * @brief Generates a hash from the received resultsets from executing the following queries in the specified
 *   order:
 *   - CLUSTER_QUERY_MYSQL_SERVERS_V2.
 *   - CLUSTER_QUERY_MYSQL_REPLICATION_HOSTGROUPS.
 *   - CLUSTER_QUERY_MYSQL_GROUP_REPLICATION_HOSTGROUPS.
 *   - CLUSTER_QUERY_MYSQL_GALERA.
 *   - CLUSTER_QUERY_MYSQL_AWS_AURORA.
 *   - CLUSTER_QUERY_MYSQL_HOSTGROUP_ATTRIBUTES.
 *   - CLUSTER_QUERY_MYSQL_SERVERS_SSL_PARAMS.
 *   - CLUSTER_QUERY_MYSQL_AWS_RDS_BGD.
 *
 *  IMPORTANT: It's assumed that the previous queries were successful and that the resultsets are received in
 *  the specified order.
 * @param results The resultsets from whose to compute the checksum. Previous described order is required.
 * @return Zero if the received resultset were empty, the computed hash otherwise.
 */
uint64_t compute_servers_tables_raw_checksum(const vector<MYSQL_RES*>& results, size_t size) {
	bool init = false;
	SpookyHash myhash {};

	for (size_t i = 0; i < size; i++) {
		uint64_t raw_hash = mysql_raw_checksum(results[i]);

		if (raw_hash != 0) {
			if (init == false) {
				init = true;
				myhash.Init(19, 3);
			}

			myhash.Update(&raw_hash, sizeof(raw_hash));
		}
	}
	uint64_t servers_hash = 0, _hash2 = 0;
	if (init) {
		myhash.Final(&servers_hash, &_hash2);
	}

	return servers_hash;
}

#ifdef PROXYSQL40
bool proxysql_snapshot_installed_builtin_server_topology(
		ProxySQL_ServerProtocol protocol, std::vector<uint32_t>& hostgroups,
		std::string& error) {
	ProxySQL_ServerBuiltinTopologyInputs inputs {};
	std::unique_ptr<SQLite3_result> replication;
	std::unique_ptr<SQLite3_result> group_replication;
	std::unique_ptr<SQLite3_result> galera;
	std::unique_ptr<SQLite3_result> aurora;
	std::unique_ptr<SQLite3_result> rds_blue_green;
	if (protocol == ProxySQL_ServerProtocol::mysql) {
		if (MyHGM == nullptr) {
			error = "MySQL runtime topology manager unavailable";
			return false;
		}
		replication.reset(MyHGM->dump_table_mysql("mysql_replication_hostgroups"));
		group_replication.reset(MyHGM->dump_table_mysql("mysql_group_replication_hostgroups"));
		galera.reset(MyHGM->dump_table_mysql("mysql_galera_hostgroups"));
		aurora.reset(MyHGM->dump_table_mysql("mysql_aws_aurora_hostgroups"));
		rds_blue_green.reset(MyHGM->dump_table_mysql("mysql_aws_rds_bgd_hostgroups"));
		if (!replication || !group_replication || !galera || !aurora || !rds_blue_green) {
			error = "failed to snapshot installed MySQL built-in topology";
			return false;
		}
		inputs.mysql_replication = replication.get();
		inputs.mysql_group_replication = group_replication.get();
		inputs.mysql_galera = galera.get();
		inputs.mysql_aurora = aurora.get();
		inputs.mysql_rds_blue_green = rds_blue_green.get();
	} else if (protocol == ProxySQL_ServerProtocol::pgsql) {
		if (PgHGM == nullptr) {
			error = "PostgreSQL runtime topology manager unavailable";
			return false;
		}
		replication.reset(PgHGM->dump_table_pgsql("pgsql_replication_hostgroups"));
		if (!replication) {
			error = "failed to snapshot installed PostgreSQL built-in topology";
			return false;
		}
		inputs.pgsql_replication = replication.get();
	} else {
		error = "invalid server runtime protocol";
		return false;
	}
	return proxysql_collect_active_builtin_server_topology(protocol, inputs, hostgroups, error);
}

void proxysql_cluster_install_v1_runtime_post_fetch(
		ProxySQL_ServerProtocol protocol, SQLite3_result* core_rows,
		const std::function<void(SQLite3_result*)>& stage_core_rows,
		const std::function<void(SQLite3_result*, const std::vector<uint32_t>&)>& commit_core_rows) {
	if (core_rows == nullptr) return;
	// Lock order: Admin servers lock -> runtime install -> HGM.
	ProxySQL_ServerRuntimeInstallLock install_lock(protocol);
	// Built before the HGM takes ownership of the rows.
	ProxySQL_ServerRuntimeSnapshot snapshot =
		proxysql_server_runtime_snapshot_from_rows(protocol, 0, *core_rows);
	std::string error;
	if (!proxysql_snapshot_installed_builtin_server_topology(protocol, snapshot.topology_hostgroups, error)) {
		// Keep the last complete topology rather than a partial read.
		snapshot.topology_hostgroups = proxysql_active_server_topology_hostgroups(protocol);
		proxy_error("Cluster: unable to snapshot the installed built-in topology, keeping the previous one: %s\n",
			error.c_str());
	}
	// The HGM commit API owns the raw resultset. No try/catch here, on
	// purpose: nothing above the Cluster pull catches exceptions, so an
	// exception from servers_add()/commit() terminates the process, exactly
	// as on every other HGM install path (Admin LOAD, the non-PROXYSQL40 pull)
	// and as in v3.0.11. Catching it here would let the pull continue as if it
	// succeeded after a partial HGM commit, and persist that state.
	// Peer rows never replace the local rows of managed discovery hostgroups:
	// each node discovers them itself.
	const std::vector<uint32_t> retained = proxysql_server_reload_retained_hostgroups(protocol);
	stage_core_rows(core_rows);
	commit_core_rows(core_rows, retained);
	proxysql_publish_server_runtime(std::move(snapshot));
}
#endif

incoming_servers_t convert_mysql_servers_resultsets(const std::vector<MYSQL_RES*>& results) {
	if (results.size() != sizeof(incoming_servers_t) / sizeof(void*)) {
		return incoming_servers_t {};
	} else {
		return incoming_servers_t {
			get_SQLite3_resulset(results[0]).release(),
			get_SQLite3_resulset(results[1]).release(),
			get_SQLite3_resulset(results[2]).release(),
			get_SQLite3_resulset(results[3]).release(),
			get_SQLite3_resulset(results[4]).release(),
			get_SQLite3_resulset(results[5]).release(),
			get_SQLite3_resulset(results[6]).release(),
			get_SQLite3_resulset(results[7]).release(),
			get_SQLite3_resulset(results[8]).release(),
		};
	}
}

incoming_pgsql_servers_t convert_pgsql_servers_resultsets(const std::vector<MYSQL_RES*>& results) {
	if (results.size() != sizeof(incoming_pgsql_servers_t) / sizeof(void*)) {
		return incoming_pgsql_servers_t {};
	} else {
		return incoming_pgsql_servers_t {
			get_SQLite3_resulset(results[0]).release(),
			get_SQLite3_resulset(results[1]).release(),
			get_SQLite3_resulset(results[2]).release(),
			get_SQLite3_resulset(results[3]).release(),
			get_SQLite3_resulset(results[4]).release(),
		};
	}
}

/**
 * @brief mysql_servers records will be fetched from remote peer and saved locally.
 *
 * @details This method involves fetching the mysql_servers records (also referred to as runtime_mysql_servers) from a remote peer 
 *    and comparing their checksum to the remote peer's checksum. If the checksums match, the local mysql_servers (i.e., runtime_mysql_servers)
 *    will be updated and saved to disk, but only if the cluster_mysql_servers_save_to_disk variable is set to true.
 * 
 *    It's important to note that the runtime_mysql_servers module is distinct from the mysql_servers_v2 module. It has 
 *    its own independent checksum (does not have dependent modules) and represents the current runtime state of the mysql_servers.
 * 
 * @param peer_runtime_mysql_server checksum and epoch of mysql_servers from remote peer 
 */
void ProxySQL_Cluster::pull_runtime_mysql_servers_from_peer(const runtime_mysql_servers_checksum_t& peer_runtime_mysql_server) {
	char * hostname = NULL;
	char * ip_address = NULL;
	uint16_t port = 0;
	char * peer_checksum = NULL;
	bool fetch_failed = false;
	pthread_mutex_lock(&GloProxyCluster->update_runtime_mysql_servers_mutex);
	nodes.get_peer_to_sync_runtime_mysql_servers(&hostname, &port, &peer_checksum, &ip_address);
	if (hostname) {
		cluster_creds_t creds {};

		MYSQL *conn = mysql_init(NULL);
		if (conn==NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_mysql_servers_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching 'MySQL Servers' from peer %s:%d started. Expected checksum %s\n", hostname, port, peer_checksum);
			proxy_info("Cluster: Fetching 'MySQL Servers' from peer %s:%d started. Expected checksum %s\n", hostname, port, peer_checksum);
			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);
			if (rc_conn) {
				MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

				// servers messages
				std::string fetch_servers_done;
				string_format("Cluster: Fetching 'MySQL Servers' from peer %s:%d completed\n", fetch_servers_done, hostname, port);
				std::string fetch_servers_err;
				string_format("Cluster: Fetching 'MySQL Servers' from peer %s:%d failed: \n", fetch_servers_err, hostname, port);

					// Create fetching query
					fetch_query query = {
						CLUSTER_QUERY_RUNTIME_MYSQL_SERVERS,
						p_cluster_counter::pulled_mysql_servers_success,
						p_cluster_counter::pulled_mysql_servers_failure,
						{ "", fetch_servers_done, fetch_servers_err }
					};

				MYSQL_RES* result = nullptr;

				if (fetch_and_store(conn, query, &result) != 0) {
					if (result) {
						mysql_free_result(result);
						result = nullptr;
					}
				} else if (!peer_resultset_ok(result, 12, CLUSTER_QUERY_RUNTIME_MYSQL_SERVERS, hostname, port)) {
					mysql_free_result(result);
					result = nullptr;
					metrics.p_counter_array[p_cluster_counter::pulled_mysql_servers_failure]->Increment();
					fetch_failed = true;
				}

				if (result != nullptr) {
					const uint64_t servers_hash = mysql_raw_checksum(result);
					const string computed_checksum{ get_checksum_from_hash(servers_hash) };
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Computed checksum for MySQL Servers from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());
					proxy_info("Cluster: Computed checksum for MySQL Servers from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());

					if (computed_checksum == peer_checksum) {
#ifdef PROXYSQL40
						// Same order as an Admin LOAD: the global Admin SQL mutex, then the
						// servers lock. The pull writes to the shared admin database, including
						// the plugin server-module tables in a transaction. v3.x writes no
						// transaction here and, as in 3.0.11, takes only the servers lock.
						proxysql_admin_global_sql_lock(GloAdmin->sql_query_global_mutex);
#endif /* PROXYSQL40 */
						GloAdmin->mysql_servers_wrlock();
						std::unique_ptr<SQLite3_result> runtime_mysql_servers_resultset = get_SQLite3_resulset(result);
#ifdef PROXYSQL40
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading runtime_mysql_servers from peer %s:%d into mysql_servers_incoming", hostname, port);
						proxysql_cluster_install_v1_runtime_post_fetch(
							ProxySQL_ServerProtocol::mysql, runtime_mysql_servers_resultset.release(),
							[](SQLite3_result* rows) { MyHGM->servers_add(rows); },
							[&](SQLite3_result* rows, const std::vector<uint32_t>& retained) {
								proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Updating runtime_mysql_servers from peer %s:%d", hostname, port);
								MyHGM->commit({ rows, peer_runtime_mysql_server }, { nullptr, {} }, true, true, true, retained, "peer");
							});
						#else
						MyHGM->servers_add(runtime_mysql_servers_resultset.get());
						MyHGM->commit({ runtime_mysql_servers_resultset.release(), peer_runtime_mysql_server }, { nullptr, {} }, true, true);
						#endif

						if (!fetch_failed && GloProxyCluster->cluster_mysql_servers_save_to_disk == true) {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving Runtime MySQL Servers to Database\n");
							GloAdmin->save_mysql_servers_runtime_to_database(false);
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk Runtime MySQL Servers from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: Saving to disk Runtime MySQL Servers from peer %s:%d\n", hostname, port);
							GloAdmin->flush_GENERIC__from_to("mysql_servers", "memory_to_disk");
						}
						GloAdmin->mysql_servers_wrunlock();
#ifdef PROXYSQL40
						proxysql_admin_global_sql_unlock(GloAdmin->sql_query_global_mutex);
#endif /* PROXYSQL40 */

						// free result
						mysql_free_result(result);

						if (!fetch_failed)
							metrics.p_counter_array[p_cluster_counter::pulled_mysql_servers_success]->Increment();
					}
				}
			} else {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Servers from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching MySQL Servers from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_mysql_servers_failure]->Increment();
				fetch_failed = true;
			}
		}
__exit_pull_mysql_servers_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (peer_checksum)
			free(peer_checksum);

		if (ip_address)
			free(ip_address);
	}
	pthread_mutex_unlock(&GloProxyCluster->update_runtime_mysql_servers_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

/**
 * @brief mysql_servers_v2 records will be fetched from remote peer. mysql_servers records will be fetched if 
 *    fetch_runtime_mysql_servers flag is true.
 * 
 * @details The previous implementation of the "pull_mysql_servers_from_peer" method fetched data from "mysql_servers" (equivalent to runtime mysql_servers) 
 *    and other dependent modules like "mysql_replication_hostgroups", "mysql_group_replication_hostgroups", "mysql_galera_hostgroups", 
 *    "mysql_aws_aurora_hostgroups", and "mysql_hostgroup_attributes". It then computed an accumulated checksum and compares it with the 
 *    peer checksum. If they matched, the configuration was loaded and saved to disk if "cluster_mysql_servers_save_to_disk" was set to true.
 *
 *    The new implementation, "pull_mysql_servers_v2_from_peer", instead fetches data from "mysql_servers_v2" (equivalent to admin mysql_servers) 
 *    and the same dependent modules. It then computes an accumulated checksum and compares it with the peer checksum. If they matched, the 
 *    configuration was loaded and saved to disk if "cluster_mysql_servers_save_to_disk" was set to true. Additionally, if the "fetch_runtime_mysql_servers" 
 *    option is enabled (if cluster_mysql_servers_sync_algorithm value is set to 1), the "mysql_servers" table will also be fetched and its checksum will be 
 *    computed and matched with the peer checksum. If they match, the configuration will be loaded and saved to disk if the "cluster_mysql_servers_save_to_disk" 
 *    option is true.
 *
 *    Apart from separately fetching the runtime mysql_servers, the primary distinction between the previous and new implementations lies in the 
 *    fetching of different tables (mysql_servers vs mysql_servers_v2) and computing of checksum. In the previous version, 
 *    the checksum for "mysql_servers" was computed and added to the checksums of other dependent modules. In contrast, the new version 
 *    calculates the checksum for "mysql_servers_v2" and combines it with the checksums of other dependent modules.
 *
 *    IMPORTANT: This function performs both the fetching of config, and conditionally the 'runtime_mysql_servers', in
 *    order to avoid extra transitory states and checksums that would result if this operation was performed in multiple
 *    steps. When required by the sync algorithm ('mysql_servers_sync_algorithm'), these two fetches and configuration
 *    promotion should be performed in a single 'atomic' operation.
 * 
 * @param peer_mysql_server_v2 checksum and epoch of mysql_servers_v2 from remote peer
 * @param peer_runtime_mysql_server checksum and epoch of mysql_servers from remote peer
 * @param fetch_runtime_mysql_servers fetch mysql_servers records if value is true
 * 
 * NOTE: pull_mysql_servers_v2_from_peer will always be called irrespective of cluster_mysql_servers_sync_algorithm value.
 */
void ProxySQL_Cluster::pull_mysql_servers_v2_from_peer(const mysql_servers_v2_checksum_t& peer_mysql_server_v2,
	const runtime_mysql_servers_checksum_t& peer_runtime_mysql_server, bool fetch_runtime_mysql_servers) {
	char* hostname = NULL;
	char* ip_address = NULL;
	uint16_t port = 0;
	char* peer_mysql_servers_v2_checksum = NULL;
	char* peer_runtime_mysql_servers_checksum = NULL;
	bool fetch_failed = false;
	pthread_mutex_lock(&GloProxyCluster->update_mysql_servers_v2_mutex);
	nodes.get_peer_to_sync_mysql_servers_v2(&hostname, &port, &peer_mysql_servers_v2_checksum, 
		&peer_runtime_mysql_servers_checksum, &ip_address);
	if (hostname) {
		cluster_creds_t creds {};

		MYSQL* conn = mysql_init(NULL);
		if (conn == NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_mysql_servers_v2_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Servers v2 from peer %s:%d started. Expected checksum %s\n", hostname, port, peer_mysql_servers_v2_checksum);
			proxy_info("Cluster: Fetching MySQL Servers v2 from peer %s:%d started. Expected checksum %s\n", hostname, port, peer_mysql_servers_v2_checksum);
			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);
			if (rc_conn) {
				MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

				std::vector<MYSQL_RES*> results(9,nullptr);

				// servers messages
				std::string fetch_servers_done = "";
				string_format("Cluster: Fetching 'MySQL Servers v2' from peer %s:%d completed\n", fetch_servers_done, hostname, port);
				std::string fetch_servers_err = "";
				string_format("Cluster: Fetching 'MySQL Servers v2' from peer %s:%d failed: \n", fetch_servers_err, hostname, port);

				// group_replication_hostgroups messages
				std::string fetch_group_replication_hostgroups = "";
				string_format("Cluster: Fetching 'MySQL Group Replication Hostgroups' from peer %s:%d\n", fetch_group_replication_hostgroups, hostname, port);
				std::string fetch_group_replication_hostgroups_err = "";
				string_format("Cluster: Fetching 'MySQL Group Replication Hostgroups' from peer %s:%d failed: \n", fetch_group_replication_hostgroups_err, hostname, port);

				// AWS Aurora messages
				std::string fetch_aws_aurora_start = "";
				string_format("Cluster: Fetching 'MySQL Aurora Hostgroups' from peer %s:%d\n", fetch_aws_aurora_start, hostname, port);
				std::string fetch_aws_aurora_err = "";
				string_format("Cluster: Fetching 'MySQL Aurora Hostgroups' from peer %s:%d failed: \n", fetch_aws_aurora_err, hostname, port);

				// Galera messages
				std::string fetch_galera_start = "";
				string_format("Cluster: Fetching 'MySQL Galera Hostgroups' from peer %s:%d\n", fetch_galera_start, hostname, port);
				std::string fetch_galera_err = "";
				string_format("Cluster: Fetching 'MySQL Galera Hostgroups' from peer %s:%d failed: \n", fetch_galera_err, hostname, port);

				// hostgroup attributes messages
				std::string fetch_hostgroup_attributes_start = "";
				string_format("Cluster: Fetching 'MySQL Hostgroup Attributes' from peer %s:%d\n", fetch_hostgroup_attributes_start, hostname, port);
				std::string fetch_hostgroup_attributes_err = "";
				string_format("Cluster: Fetching 'MySQL Hostgroup Attributes' from peer %s:%d failed: \n", fetch_hostgroup_attributes_err, hostname, port);

				// mysql servers ssl params messages
				std::string fetch_mysql_servers_ssl_params_start = "";
				string_format("Cluster: Fetching 'MySQL Servers SSL Params' from peer %s:%d\n", fetch_mysql_servers_ssl_params_start, hostname, port);
				std::string fetch_mysql_servers_ssl_params_err = "";
				string_format("Cluster: Fetching 'MySQL Servers SSL Params' from peer %s:%d failed: \n", fetch_mysql_servers_ssl_params_err, hostname, port);

				// AWS RDS BGD hostgroups messages
				std::string fetch_aws_rds_bgd_start = "";
				string_format("Cluster: Fetching 'MySQL AWS RDS BGD Hostgroups' from peer %s:%d\n", fetch_aws_rds_bgd_start, hostname, port);
				std::string fetch_aws_rds_bgd_err = "";
				string_format("Cluster: Fetching 'MySQL AWS RDS BGD Hostgroups' from peer %s:%d failed: \n", fetch_aws_rds_bgd_err, hostname, port);

				// Create fetching queries

				/**
				 * @brief Array of queries definitions used to fetch data from a peer.
				 * @details All the queries defined here require to be updated if their target table definition is
				 *  changed. More details on 'CLUSTER_QUERY_MYSQL_REPLICATION_HOSTGROUPS' definition.
				 */
					fetch_query queries[] = {
						{
							CLUSTER_QUERY_MYSQL_SERVERS_V2,
							p_cluster_counter::pulled_mysql_servers_success,
							p_cluster_counter::pulled_mysql_servers_failure,
							{ "", fetch_servers_done, fetch_servers_err }
						},
					{
						CLUSTER_QUERY_MYSQL_REPLICATION_HOSTGROUPS,
						p_cluster_counter::pulled_mysql_servers_replication_hostgroups_success,
						p_cluster_counter::pulled_mysql_servers_replication_hostgroups_failure,
						{ "", "", fetch_servers_err }
					},
					{
						CLUSTER_QUERY_MYSQL_GROUP_REPLICATION_HOSTGROUPS,
						p_cluster_counter::pulled_mysql_servers_group_replication_hostgroups_success,
						p_cluster_counter::pulled_mysql_servers_group_replication_hostgroups_failure,
						{ fetch_group_replication_hostgroups, "", fetch_group_replication_hostgroups_err }
					},
					{
						CLUSTER_QUERY_MYSQL_GALERA,
						p_cluster_counter::pulled_mysql_servers_galera_hostgroups_success,
						p_cluster_counter::pulled_mysql_servers_galera_hostgroups_failure,
						{ fetch_galera_start, "", fetch_galera_err } },
					{
						CLUSTER_QUERY_MYSQL_AWS_AURORA,
						p_cluster_counter::pulled_mysql_servers_aws_aurora_hostgroups_success,
						p_cluster_counter::pulled_mysql_servers_aws_aurora_hostgroups_failure,
						{ fetch_aws_aurora_start, "", fetch_aws_aurora_err }
					},
					{
						CLUSTER_QUERY_MYSQL_HOSTGROUP_ATTRIBUTES,
						p_cluster_counter::pulled_mysql_servers_hostgroup_attributes_success,
						p_cluster_counter::pulled_mysql_servers_hostgroup_attributes_failure,
						{ fetch_hostgroup_attributes_start, "", fetch_hostgroup_attributes_err }
					},
					{
						CLUSTER_QUERY_MYSQL_SERVERS_SSL_PARAMS,
						p_cluster_counter::pulled_mysql_servers_ssl_params_success,
						p_cluster_counter::pulled_mysql_servers_ssl_params_failure,
						{ fetch_mysql_servers_ssl_params_start, "", fetch_mysql_servers_ssl_params_err }
					},
					{
						CLUSTER_QUERY_MYSQL_AWS_RDS_BGD,
						p_cluster_counter::pulled_mysql_servers_aws_rds_bgd_hostgroups_success,
						p_cluster_counter::pulled_mysql_servers_aws_rds_bgd_hostgroups_failure,
						{ fetch_aws_rds_bgd_start, "", fetch_aws_rds_bgd_err }
					}
				};

				bool fetching_error = false;
				for (size_t i = 0; i < sizeof(queries) / sizeof(fetch_query); i++) {
					MYSQL_RES* fetch_res = nullptr;
					int it_err = fetch_and_store(conn, queries[i], &fetch_res);

					if (it_err == 0) {
						results[i] = fetch_res;
					} else {
						fetching_error = true;
						fetch_failed = true;
						break;
					}
				}

				// fetch_runtime_mysql_servers value depends on 'cluster_mysql_servers_sync_algorithm'
				if (fetch_runtime_mysql_servers == true) {
					// Fetching runtime mysql servers (mysql_servers) configuration from remote peer
					std::string fetch_runtime_servers_done = "";
					string_format("Cluster: Fetching 'MySQL Servers' from peer %s:%d completed\n", fetch_runtime_servers_done, hostname, port);
					std::string fetch_runtime_servers_err = "";
					string_format("Cluster: Fetching 'MySQL Servers' from peer %s:%d failed: \n", fetch_runtime_servers_err, hostname, port);

					// Query definition used to fetch data from a peer.
						fetch_query query = {
							CLUSTER_QUERY_RUNTIME_MYSQL_SERVERS,
							p_cluster_counter::pulled_mysql_servers_success,
							p_cluster_counter::pulled_mysql_servers_failure,
							{ "", fetch_runtime_servers_done, fetch_runtime_servers_err }
						};

					MYSQL_RES* fetch_res = nullptr;
					if (fetch_and_store(conn, query, &fetch_res) == 0) {
						results[8] = fetch_res;
					} else {
						fetching_error = true;
					}
				}

				if (fetching_error == false && !(
					peer_resultset_ok(results[0], 12, CLUSTER_QUERY_MYSQL_SERVERS_V2, hostname, port) &&
					peer_resultset_ok(results[1], 4, CLUSTER_QUERY_MYSQL_REPLICATION_HOSTGROUPS, hostname, port) &&
					peer_resultset_ok(results[2], 9, CLUSTER_QUERY_MYSQL_GROUP_REPLICATION_HOSTGROUPS, hostname, port, { 0, 1, 2, 3, 4, 5, 6, 7 }) &&
					peer_resultset_ok(results[3], 9, CLUSTER_QUERY_MYSQL_GALERA, hostname, port, { 0, 1, 2, 3, 4, 5, 6, 7 }) &&
					peer_resultset_ok(results[4], 15, CLUSTER_QUERY_MYSQL_AWS_AURORA, hostname, port, { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 }) &&
					peer_resultset_ok(results[5], 12, CLUSTER_QUERY_MYSQL_HOSTGROUP_ATTRIBUTES, hostname, port) &&
					peer_resultset_ok(results[6], 12, CLUSTER_QUERY_MYSQL_SERVERS_SSL_PARAMS, hostname, port) &&
					peer_resultset_ok(results[7], 11, CLUSTER_QUERY_MYSQL_AWS_RDS_BGD, hostname, port, { 0, 1, 4, 5, 6, 7, 8, 9, 10 }) &&
					(fetch_runtime_mysql_servers == false || peer_resultset_ok(results[8], 12, CLUSTER_QUERY_RUNTIME_MYSQL_SERVERS, hostname, port)))) {
					metrics.p_counter_array[p_cluster_counter::pulled_mysql_servers_failure]->Increment();
					fetching_error = true;
					fetch_failed = true;
				}

				if (fetching_error == false) {
					const uint64_t servers_hash = compute_servers_tables_raw_checksum(results, 8); // ignore runtime_mysql_servers in checksum calculation
					const string computed_checksum{ get_checksum_from_hash(servers_hash) };
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Computed checksum for MySQL Servers v2 from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());
					proxy_info("Cluster: Computed checksum for MySQL Servers v2 from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());

					bool runtime_checksum_matches = true;

					if (results[8]) {
						const uint64_t runtime_mysql_server_hash = mysql_raw_checksum(results[8]);
						const std::string runtime_mysql_server_computed_checksum = get_checksum_from_hash(runtime_mysql_server_hash);
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Computed checksum for MySQL Servers from peer %s:%d : %s\n", hostname, port, runtime_mysql_server_computed_checksum.c_str());
						proxy_info("Cluster: Computed checksum for MySQL Servers from peer %s:%d : %s\n", hostname, port, runtime_mysql_server_computed_checksum.c_str());
						runtime_checksum_matches = (runtime_mysql_server_computed_checksum == peer_runtime_mysql_servers_checksum);
					}

					if (computed_checksum == peer_mysql_servers_v2_checksum && runtime_checksum_matches == true) {
						// we are OK to sync!
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching checksum for 'MySQL Servers' from peer %s:%d successful. Checksum: %s\n", hostname, port, computed_checksum.c_str());
						proxy_info("Cluster: Fetching checksum for 'MySQL Servers' from peer %s:%d successful. Checksum: %s\n", hostname, port, computed_checksum.c_str());
#ifdef PROXYSQL40
						// Same order as an Admin LOAD: the global Admin SQL mutex, then the
						// servers lock. The pull writes to the shared admin database, including
						// the plugin server-module tables in a transaction. v3.x writes no
						// transaction here and, as in 3.0.11, takes only the servers lock.
						proxysql_admin_global_sql_lock(GloAdmin->sql_query_global_mutex);
#endif /* PROXYSQL40 */
						GloAdmin->mysql_servers_wrlock();
						// Convert only after every operation that can reject the fetched
						// module state. The runtime load path takes ownership of these
						// SQLite resultsets.
						const incoming_servers_t incoming_servers{ convert_mysql_servers_resultsets(results) };
						// sync mysql_servers
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Writing mysql_servers table\n");
						proxy_info("Cluster: Writing mysql_servers table\n");
						GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_SERVERS);
						MYSQL_ROW row;
						auto execute = [&](const char *sql, auto bind) {
							auto [rc, statement_unique] = GloAdmin->admindb->prepare_v2(sql);
							ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
							bind(statement_unique.get());
							char *error = NULL;
							int cols = 0;
							int affected_rows = 0;
							SQLite3_result *resultset = GloAdmin->admindb->execute_prepared(statement_unique.get(), &error, &cols, &affected_rows);
							if (error) {
								proxy_error("SQLITE error: %s --- %s\n", error, sql);
								free(error);
							}
							return resultset;
						};
						while ((row = mysql_fetch_row(results[0]))) {
							const char *status = row[4];
							if (strcmp(status, "SHUNNED") == 0 || strcmp(status, "SHUNNED_AWS_BGD") == 0) {
								status = "ONLINE";
						}
							execute(
								"INSERT INTO mysql_servers (hostgroup_id, hostname, port, gtid_port, status, weight, compression, max_connections, max_replication_lag, use_ssl, max_latency_ms, comment) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
								[&](sqlite3_stmt *statement) {
									int rc = (*proxy_sqlite3_bind_int64)(statement, 1, atol(row[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_text)(statement, 2, row[1], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 3, atol(row[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 4, atol(row[3])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_text)(statement, 5, status, -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 6, atol(row[5])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 7, atol(row[6])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 8, atol(row[7])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 9, atol(row[8])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 10, atol(row[9])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 11, atol(row[10])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_text)(statement, 12, row[11], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								}
							);
						}

						// sync mysql_replication_hostgroups
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Writing mysql_replication_hostgroups table\n");
						proxy_info("Cluster: Writing mysql_replication_hostgroups table\n");
						GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_REPLICATION_HOSTGROUPS);
						while ((row = mysql_fetch_row(results[1]))) {
							execute(
								"INSERT INTO mysql_replication_hostgroups (writer_hostgroup, reader_hostgroup, check_type, comment) VALUES (?1, ?2, ?3, ?4)",
								[&](sqlite3_stmt *statement) {
									int rc = (*proxy_sqlite3_bind_int64)(statement, 1, atol(row[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 2, atol(row[1])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_text)(statement, 3, row[2], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_text)(statement, 4, row[3], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								}
							);
						}

						// sync mysql_group_replication_hostgroups
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Writing mysql_group_replication_hostgroups table\n");
						proxy_info("Cluster: Writing mysql_group_replication_hostgroups table\n");
						GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_GROUP_REPLICATION_HOSTGROUPS);
						char* error = NULL;
						int cols = 0;
						int affected_rows = 0;
						SQLite3_result* resultset = NULL;
						while ((row = mysql_fetch_row(results[2]))) {
							execute(
								"INSERT INTO mysql_group_replication_hostgroups ( "
									"writer_hostgroup, backup_writer_hostgroup, reader_hostgroup, offline_hostgroup, active, "
									"max_writers, writer_is_also_reader, max_transactions_behind, comment) "
								"VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
								[&](sqlite3_stmt *statement) {
									int rc = (*proxy_sqlite3_bind_int64)(statement, 1, atol(row[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 2, atol(row[1])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 3, atol(row[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 4, atol(row[3])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 5, atol(row[4])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 6, atol(row[5])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 7, atol(row[6])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 8, atol(row[7])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									// in case of comment being null, bind a NULL instead of an empty string
									if (row[8] != nullptr) {
										rc = (*proxy_sqlite3_bind_text)(statement, 9, row[8], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									} else {
										rc = (*proxy_sqlite3_bind_null)(statement, 9); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								}
							}
							);
						}
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Dumping fetched 'mysql_group_replication_hostgroups'\n");
						proxy_info("Dumping fetched 'mysql_group_replication_hostgroups'\n");
						GloAdmin->admindb->execute_statement((char*)"SELECT * FROM mysql_group_replication_hostgroups", &error, &cols, &affected_rows, &resultset);
						resultset->dump_to_stderr();
						delete resultset;

						// sync mysql_galera_hostgroups
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Writing mysql_galera_hostgroups table\n");
						proxy_info("Cluster: Writing mysql_galera_hostgroups table\n");
						GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_GALERA_HOSTGROUPS);
						while ((row = mysql_fetch_row(results[3]))) {
							execute(
								"INSERT INTO mysql_galera_hostgroups ( "
									"writer_hostgroup, backup_writer_hostgroup, reader_hostgroup, offline_hostgroup, active, "
									"max_writers, writer_is_also_reader, max_transactions_behind, comment) "
								"VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
								[&](sqlite3_stmt *statement) {
									int rc = (*proxy_sqlite3_bind_int64)(statement, 1, atol(row[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 2, atol(row[1])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 3, atol(row[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 4, atol(row[3])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 5, atol(row[4])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 6, atol(row[5])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 7, atol(row[6])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 8, atol(row[7])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									// in case of comment being null, bind a NULL instead of an empty string
									if (row[8] != nullptr) {
										rc = (*proxy_sqlite3_bind_text)(statement, 9, row[8], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									} else {
										rc = (*proxy_sqlite3_bind_null)(statement, 9); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								}
							}
							);
						}
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Dumping fetched 'mysql_galera_hostgroups'\n");
						proxy_info("Dumping fetched 'mysql_galera_hostgroups'\n");
						GloAdmin->admindb->execute_statement((char*)"SELECT * FROM mysql_galera_hostgroups", &error, &cols, &affected_rows, &resultset);
						resultset->dump_to_stderr();
						delete resultset;

						// sync mysql_aws_aurora_hostgroups
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Writing mysql_aws_aurora_hostgroups table\n");
						proxy_info("Cluster: Writing mysql_aws_aurora_hostgroups table\n");
						GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_AWS_AURORA_HOSTGROUPS);
						while ((row = mysql_fetch_row(results[4]))) {
							execute(
								"INSERT INTO mysql_aws_aurora_hostgroups ( "
								"writer_hostgroup, reader_hostgroup, active, aurora_port, domain_name, max_lag_ms, check_interval_ms, "
								"check_timeout_ms, writer_is_also_reader, new_reader_weight, add_lag_ms, min_lag_ms, lag_num_checks, autopurge_missing_checks, comment) "
								"VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
								[&](sqlite3_stmt *statement) {
									int rc = (*proxy_sqlite3_bind_int64)(statement, 1, atol(row[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 2, atol(row[1])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 3, atol(row[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 4, atol(row[3])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_text)(statement, 5, row[4], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 6, atol(row[5])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 7, atol(row[6])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 8, atol(row[7])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 9, atol(row[8])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 10, atol(row[9])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 11, atol(row[10])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 12, atol(row[11])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 13, atol(row[12])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 14, atol(row[13])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									// in case of comment being null, bind a NULL instead of an empty string
									if (row[14] != nullptr) {
										rc = (*proxy_sqlite3_bind_text)(statement, 15, row[14], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									} else {
										rc = (*proxy_sqlite3_bind_null)(statement, 15); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								}
							}
							);
						}
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Dumping fetched 'mysql_aws_aurora_hostgroups'\n");
						proxy_info("Dumping fetched 'mysql_aws_aurora_hostgroups'\n");
						GloAdmin->admindb->execute_statement((char*)"SELECT * FROM mysql_aws_aurora_hostgroups", &error, &cols, &affected_rows, &resultset);
						resultset->dump_to_stderr();
						delete resultset;

						// sync mysql_hostgroup_attributes
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Writing mysql_hostgroup_attributes table\n");
						proxy_info("Cluster: Writing mysql_hostgroup_attributes table\n");
						GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_HOSTGROUP_ATTRIBUTES);
						{
							const char* q = (const char*)"INSERT INTO mysql_hostgroup_attributes ( "
								"hostgroup_id, max_num_online_servers, autocommit, free_connections_pct, "
								"init_connect, multiplex, connection_warming, throttle_connections_per_sec, "
								"ignore_session_variables, hostgroup_settings, servers_defaults, comment) VALUES "
								"(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";
							auto [rc, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
							ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
							sqlite3_stmt *statement1 = statement1_unique.get();

								while ((row = mysql_fetch_row(results[5]))) {
									rc=(*proxy_sqlite3_bind_int64)(statement1, 1, atol(row[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // hostgroup_id
								rc=(*proxy_sqlite3_bind_int64)(statement1, 2, atol(row[1])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // max_num_online_servers
								rc=(*proxy_sqlite3_bind_int64)(statement1, 3, atol(row[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // autocommit
								rc=(*proxy_sqlite3_bind_int64)(statement1, 4, atol(row[3])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // free_connections_pct
								rc=(*proxy_sqlite3_bind_text)(statement1, 5, row[4], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // variable_name
								rc=(*proxy_sqlite3_bind_int64)(statement1, 6, atol(row[5])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // multiplex
								rc=(*proxy_sqlite3_bind_int64)(statement1, 7, atol(row[6])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // connection_warming
								rc=(*proxy_sqlite3_bind_int64)(statement1, 8, atol(row[7])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // throttle_connections_per_sec
								rc=(*proxy_sqlite3_bind_text)(statement1, 9, row[8], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // ignore_session_variables
								rc=(*proxy_sqlite3_bind_text)(statement1, 10,row[9], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // hostgroup_settings
								rc=(*proxy_sqlite3_bind_text)(statement1, 11, row[10], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // servers_defaults
								rc=(*proxy_sqlite3_bind_text)(statement1, 12, row[11], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // comment
									SAFE_SQLITE3_STEP2(statement1);
									rc = (*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								}
							}

						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Dumping fetched 'mysql_hostgroup_attributes'\n");
						proxy_info("Dumping fetched 'mysql_hostgroup_attributes'\n");
						GloAdmin->admindb->execute_statement((char*)"SELECT * FROM mysql_hostgroup_attributes", &error, &cols, &affected_rows, &resultset);
						resultset->dump_to_stderr();
						delete resultset;

						// sync mysql_servers_ssl_params
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Writing mysql_servers_ssl_params table\n");
						proxy_info("Cluster: Writing mysql_servers_ssl_params table\n");
						GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_SERVERS_SSL_PARAMS);
						{
							const char* q = (const char*)"INSERT INTO mysql_servers_ssl_params (hostname, port, username, ssl_ca, ssl_cert, ssl_key, ssl_capath, ssl_crl, ssl_crlpath, ssl_cipher, tls_version, comment) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";
							auto [rc, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
							ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
							sqlite3_stmt *statement1 = statement1_unique.get();

								while ((row = mysql_fetch_row(results[6]))) {
									rc=(*proxy_sqlite3_bind_text)(statement1,  1,  row[0],  -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // hostname
								rc=(*proxy_sqlite3_bind_int64)(statement1, 2,  atol(row[1]));                  ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // port
								rc=(*proxy_sqlite3_bind_text)(statement1,  3,  row[2],  -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // username
								rc=(*proxy_sqlite3_bind_text)(statement1,  4,  row[3],  -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // ssl_ca
								rc=(*proxy_sqlite3_bind_text)(statement1,  5,  row[4],  -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // ssl_cert
								rc=(*proxy_sqlite3_bind_text)(statement1,  6,  row[5],  -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // ssl_key
								rc=(*proxy_sqlite3_bind_text)(statement1,  7,  row[6],  -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // ssl_capath
								rc=(*proxy_sqlite3_bind_text)(statement1,  8,  row[7],  -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // ssl_crl
								rc=(*proxy_sqlite3_bind_text)(statement1,  9,  row[8],  -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // ssl_crlpath
								rc=(*proxy_sqlite3_bind_text)(statement1,  10, row[9],  -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // ssl_cipher
								rc=(*proxy_sqlite3_bind_text)(statement1,  11, row[10], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // tls_version
								rc=(*proxy_sqlite3_bind_text)(statement1,  12, row[11], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // comment
									SAFE_SQLITE3_STEP2(statement1);
									rc = (*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								}
							}

						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Dumping fetched 'mysql_servers_ssl_params'\n");
						proxy_info("Dumping fetched 'mysql_servers_ssl_params'\n");
						GloAdmin->admindb->execute_statement((char*)"SELECT * FROM mysql_servers_ssl_params", &error, &cols, &affected_rows, &resultset);
						resultset->dump_to_stderr();
						delete resultset;

						// sync mysql_aws_rds_bgd_hostgroups
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Writing mysql_aws_rds_bgd_hostgroups table\n");
						proxy_info("Cluster: Writing mysql_aws_rds_bgd_hostgroups table\n");
						GloAdmin->admindb->execute(SQLQueries::DELETE_MYSQL_AWS_RDS_BGD_HOSTGROUPS);
						{
							const char* q = (const char*)"INSERT INTO mysql_aws_rds_bgd_hostgroups ("
								"writer_hostgroup, reader_hostgroup, green_writer_hostgroup, green_reader_hostgroup, "
								"active, writer_is_also_reader, check_interval_ms, check_timeout_ms, comment) "
								"VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
							auto [rc, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
							ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
							sqlite3_stmt *statement1 = statement1_unique.get();

							while ((row = mysql_fetch_row(results[7]))) {
								rc=(*proxy_sqlite3_bind_int64)(statement1, 1, atol(row[0])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // writer_hostgroup
								rc=(*proxy_sqlite3_bind_int64)(statement1, 2, atol(row[1])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // reader_hostgroup
								if (row[2]) {
									rc=(*proxy_sqlite3_bind_int64)(statement1, 3, atol(row[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // green_writer_hostgroup
								} else {
									rc=(*proxy_sqlite3_bind_null)(statement1, 3); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								}
								if (row[3]) {
									rc=(*proxy_sqlite3_bind_int64)(statement1, 4, atol(row[3])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // green_reader_hostgroup
								} else {
									rc=(*proxy_sqlite3_bind_null)(statement1, 4); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								}
								rc=(*proxy_sqlite3_bind_int64)(statement1, 5, atol(row[4])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // active
								rc=(*proxy_sqlite3_bind_int64)(statement1, 6, atol(row[5])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // writer_is_also_reader
								rc=(*proxy_sqlite3_bind_int64)(statement1, 7, atol(row[6])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // check_interval_ms
								rc=(*proxy_sqlite3_bind_int64)(statement1, 8, atol(row[7])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // check_timeout_ms
								rc=(*proxy_sqlite3_bind_text)(statement1, 9, row[8], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // comment
								SAFE_SQLITE3_STEP2(statement1);
								rc = (*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
								rc = (*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
							}
						}

						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Dumping fetched 'mysql_aws_rds_bgd_hostgroups'\n");
						proxy_info("Dumping fetched 'mysql_aws_rds_bgd_hostgroups'\n");
						GloAdmin->admindb->execute_statement((char*)"SELECT * FROM mysql_aws_rds_bgd_hostgroups", &error, &cols, &affected_rows, &resultset);
						resultset->dump_to_stderr();
						delete resultset;

						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading to runtime MySQL Servers v2 from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: Loading to runtime MySQL Servers v2 from peer %s:%d\n", hostname, port);
						GloAdmin->load_mysql_servers_to_runtime(incoming_servers, peer_runtime_mysql_server, peer_mysql_server_v2);

						if (GloProxyCluster->cluster_mysql_servers_save_to_disk == true) {
							if (fetch_runtime_mysql_servers == true) {
								proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving Runtime MySQL Servers to Database\n");
								GloAdmin->save_mysql_servers_runtime_to_database(false);
                            }
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk MySQL Servers v2 from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: Saving to disk MySQL Servers v2 from peer %s:%d\n", hostname, port);
							GloAdmin->flush_GENERIC__from_to("mysql_servers", "memory_to_disk");
						} else {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Not saving to disk MySQL Servers from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: Not saving to disk MySQL Servers from peer %s:%d\n", hostname, port);
						}
						GloAdmin->mysql_servers_wrunlock();
#ifdef PROXYSQL40
						proxysql_admin_global_sql_unlock(GloAdmin->sql_query_global_mutex);
#endif /* PROXYSQL40 */
					} else {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Servers v2 from peer %s:%d failed: Checksum changed from %s to %s\n",
							hostname, port, peer_mysql_servers_v2_checksum, computed_checksum.c_str());
						proxy_info(
							"Cluster: Fetching MySQL Servers v2 from peer %s:%d failed: Checksum changed from %s to %s\n",
							hostname, port, peer_mysql_servers_v2_checksum, computed_checksum.c_str()
						);
						metrics.p_counter_array[p_cluster_counter::pulled_mysql_servers_failure]->Increment();
						fetch_failed = true;
					}

					if (!fetch_failed)
						metrics.p_counter_array[p_cluster_counter::pulled_mysql_servers_success]->Increment();
				}

				// A later peer/module fetch can fail after earlier resultsets were
				// stored, so cleanup cannot depend on the aggregate fetch status.
				for (MYSQL_RES* result : results) {
					if (result) {
						mysql_free_result(result);
					}
				}
			} else {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching MySQL Servers from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching MySQL Servers from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_mysql_servers_failure]->Increment();
				fetch_failed = true;
			}
		}
	__exit_pull_mysql_servers_v2_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (ip_address)
			free(ip_address);

		if (peer_mysql_servers_v2_checksum)
			free (peer_mysql_servers_v2_checksum);

		if (peer_runtime_mysql_servers_checksum)
			free(peer_runtime_mysql_servers_checksum);
	}
	pthread_mutex_unlock(&GloProxyCluster->update_mysql_servers_v2_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

void ProxySQL_Cluster::pull_global_variables_from_peer(const string& var_type, const string& expected_checksum, const time_t epoch) {
	char * hostname = NULL;
	char * ip_address = NULL;
	uint16_t port = 0;
	char* vars_type_str = nullptr;
	p_cluster_counter::metric success_metric = p_cluster_counter::metric(-1);
	p_cluster_counter::metric failure_metric = p_cluster_counter::metric(-1);

	if (var_type == "mysql") {
		vars_type_str = const_cast<char*>("MySQL");
		success_metric = p_cluster_counter::pulled_mysql_variables_success;
		failure_metric = p_cluster_counter::pulled_mysql_variables_failure;
	} else if (var_type == "admin") {
		vars_type_str = const_cast<char*>("Admin");
		success_metric = p_cluster_counter::pulled_admin_variables_success;
		failure_metric = p_cluster_counter::pulled_admin_variables_failure;
	} else if (var_type == "ldap") {
		vars_type_str = const_cast<char*>("LDAP");
		success_metric = p_cluster_counter::pulled_ldap_variables_success;
		failure_metric = p_cluster_counter::pulled_ldap_variables_failure;
	} else if (var_type == "pgsql") {
		vars_type_str = const_cast<char*>("PostgreSQL");
		success_metric = p_cluster_counter::pulled_pgsql_variables_success;
		failure_metric = p_cluster_counter::pulled_pgsql_variables_failure;
	} else {
		proxy_error("Invalid parameter supplied to 'pull_global_variables_from_peer': var_type=%s\n", var_type.c_str());
		assert(0);
	}

	bool fetch_failed = false;
	pthread_mutex_lock(&GloProxyCluster->update_mysql_variables_mutex);
	if (var_type == "mysql") {
		nodes.get_peer_to_sync_mysql_variables(&hostname, &port, &ip_address);
	} else if (var_type == "admin") {
		nodes.get_peer_to_sync_admin_variables(&hostname, &port, &ip_address);
	} else if (var_type == "ldap"){
		nodes.get_peer_to_sync_ldap_variables(&hostname, &port, &ip_address);
	} else if (var_type == "pgsql") {
		nodes.get_peer_to_sync_pgsql_variables(&hostname, &port, &ip_address);
	} else {
		proxy_error("Invalid parameter supplied to 'pull_global_variables_from_peer': var_type=%s\n", var_type.c_str());
		assert(0);
	}

	if (hostname) {
		cluster_creds_t creds {};

		MYSQL *conn = mysql_init(NULL);
		if (conn == NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_mysql_variables_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_info("Cluster: Fetching %s variables from peer %s:%d started\n", vars_type_str, hostname, port);
			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);

			if (rc_conn) {
				MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

				std::string s_query = "";
				string_format("SELECT * FROM runtime_global_variables WHERE variable_name LIKE '%s-%%'", s_query, var_type.c_str());
				if (var_type == "mysql") {
					s_query += " AND variable_name NOT IN ('mysql-threads')";
				}
				if (GloVars.cluster_sync_interfaces == false) {
					if (var_type == "admin") {
						s_query += " AND variable_name NOT IN " + string(CLUSTER_SYNC_INTERFACES_ADMIN);
					} else if (var_type == "mysql") {
						s_query += " AND variable_name NOT IN " + string(CLUSTER_SYNC_INTERFACES_MYSQL);
					} else if (var_type == "pgsql") {
						s_query += " AND variable_name NOT IN " + string(CLUSTER_SYNC_INTERFACES_PGSQL);
					}
				}
				s_query += " ORDER BY variable_name";
				int rc_query = mysql_query(conn, s_query.c_str());

				if (rc_query == 0) {
					MYSQL_RES *result = mysql_store_result(conn);
					if (!peer_resultset_ok(result, 2, s_query.c_str(), hostname, port)) {
						mysql_free_result(result);
						metrics.p_counter_array[failure_metric]->Increment();
						fetch_failed = true;
						goto __exit_pull_mysql_variables_from_peer;
					}
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching %s Variables from peer %s:%d completed\n", vars_type_str, hostname, port);
					proxy_info("Cluster: Fetching %s Variables from peer %s:%d completed\n", vars_type_str, hostname, port);

					uint64_t glovars_hash = mysql_raw_checksum(result);
					string computed_checksum { get_checksum_from_hash(glovars_hash) };
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Computed checksum for %s Variables from peer %s:%d : %s\n", vars_type_str, hostname, port, computed_checksum.c_str());
					proxy_info("Cluster: Computed checksum for %s Variables from peer %s:%d : %s\n", vars_type_str, hostname, port, computed_checksum.c_str());

					if (expected_checksum == computed_checksum) {

					std::string d_query = "";
					// remember that we read from runtime_global_variables but write into global_variables
					string_format("DELETE FROM global_variables WHERE variable_name LIKE '%s-%%'", d_query, var_type.c_str());
					if (var_type == "mysql") {
						d_query += " AND variable_name NOT IN ('mysql-threads')";
					}
					if (GloVars.cluster_sync_interfaces == false) {
						if (var_type == "admin") {
							d_query += " AND variable_name NOT IN " + string(CLUSTER_SYNC_INTERFACES_ADMIN);
						} else if (var_type == "mysql") {
							d_query += " AND variable_name NOT IN " + string(CLUSTER_SYNC_INTERFACES_MYSQL);
						} else if (var_type == "pgsql") {
							d_query += " AND variable_name NOT IN " + string(CLUSTER_SYNC_INTERFACES_PGSQL);
						}
					}
					GloAdmin->admindb->execute(d_query.c_str());

					MYSQL_ROW row;
					char *q = (char *)"INSERT OR REPLACE INTO global_variables (variable_name, variable_value) VALUES (?1 , ?2)";
					auto [rc1, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
					ASSERT_SQLITE_OK(rc1, GloAdmin->admindb);
					sqlite3_stmt *statement1 = statement1_unique.get();

					while ((row = mysql_fetch_row(result))) {
						int rc=(*proxy_sqlite3_bind_text)(statement1, 1, row[0], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // variable_name
						rc=(*proxy_sqlite3_bind_text)(statement1, 2, row[1], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // variable_value

						SAFE_SQLITE3_STEP2(statement1);
						rc=(*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
						rc=(*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
					}
					// RAII auto-finalizes statement1
					mysql_free_result(result);
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading to runtime %s Variables from peer %s:%d\n", vars_type_str, hostname, port);
					proxy_info("Cluster: Loading to runtime %s Variables from peer %s:%d\n", vars_type_str, hostname, port);

					if (var_type == "mysql") {
						GloAdmin->load_mysql_variables_to_runtime(expected_checksum, epoch);

						if (GloProxyCluster->cluster_mysql_variables_save_to_disk == true) {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk MySQL Variables from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: Saving to disk MySQL Variables from peer %s:%d\n", hostname, port);
							GloAdmin->flush_mysql_variables__from_memory_to_disk();
						}
					} else if (var_type == "admin") {
						GloAdmin->load_admin_variables_to_runtime(expected_checksum, epoch, false);

						if (GloProxyCluster->cluster_admin_variables_save_to_disk == true) {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk Admin Variables from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: Saving to disk Admin Variables from peer %s:%d\n", hostname, port);
							GloAdmin->flush_admin_variables__from_memory_to_disk();
						}

					} else if (var_type == "ldap") {
						GloAdmin->load_ldap_variables_to_runtime(expected_checksum, epoch);

						if (GloProxyCluster->cluster_ldap_variables_save_to_disk == true) {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk LDAP Variables from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: Saving to disk LDAP Variables from peer %s:%d\n", hostname, port);
							GloAdmin->flush_ldap_variables__from_memory_to_disk();
						}
					} else if (var_type == "pgsql") {
						GloAdmin->load_pgsql_variables_to_runtime(expected_checksum, epoch);

						if (GloProxyCluster->cluster_pgsql_variables_save_to_disk == true) {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk PostgreSQL Variables from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: Saving to disk PostgreSQL Variables from peer %s:%d\n", hostname, port);
							GloAdmin->flush_pgsql_variables__from_memory_to_disk();
						}
					} else {
						proxy_error("Invalid parameter supplied to 'pull_global_variables_from_peer': var_type=%s\n", var_type.c_str());
						assert(0);
					}
					metrics.p_counter_array[success_metric]->Increment();
					} else {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching %s Variables from peer %s:%d failed: Checksum changed from %s to %s\n",
							vars_type_str, hostname, port, expected_checksum.c_str(), computed_checksum.c_str());
						proxy_info(
							"Cluster: Fetching %s Variables from peer %s:%d failed: Checksum changed from %s to %s\n",
							vars_type_str, hostname, port, expected_checksum.c_str(), computed_checksum.c_str()
						);
						metrics.p_counter_array[failure_metric]->Increment();
						fetch_failed = true;
					}
				} else {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching %s Variables from peer %s:%d failed: %s\n", vars_type_str, hostname, port, mysql_error(conn));
					proxy_info("Cluster: Fetching %s Variables from peer %s:%d failed: %s\n", vars_type_str, hostname, port, mysql_error(conn));
					metrics.p_counter_array[failure_metric]->Increment();
					fetch_failed = true;
				}
			} else {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching %s Variables from peer %s:%d failed: %s\n", vars_type_str, hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching %s Variables from peer %s:%d failed: %s\n", vars_type_str, hostname, port, mysql_error(conn));
				metrics.p_counter_array[failure_metric]->Increment();
				fetch_failed = true;
			}
		}
__exit_pull_mysql_variables_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (ip_address)
			free(ip_address);
	}
	pthread_mutex_unlock(&GloProxyCluster->update_mysql_variables_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

void ProxySQL_Cluster::pull_proxysql_servers_from_peer(const std::string& expected_checksum, const time_t epoch) {
	char * hostname = NULL;
	char * ip_address = NULL;
	uint16_t port = 0;
	bool fetch_failed = false;
	pthread_mutex_lock(&GloProxyCluster->update_proxysql_servers_mutex);
	nodes.get_peer_to_sync_proxysql_servers(&hostname, &port, &ip_address);
	if (hostname) {
		cluster_creds_t creds {};

		MYSQL *conn = mysql_init(NULL);
		if (conn==NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_proxysql_servers_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching ProxySQL Servers from peer %s:%d started. Expected checksum: %s\n",
				hostname, port, expected_checksum.c_str());
			proxy_info(
				"Cluster: Fetching ProxySQL Servers from peer %s:%d started. Expected checksum: %s\n",
				hostname, port, expected_checksum.c_str()
			);
			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);
			if (rc_conn) {
				MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

				int rc_query = mysql_query(conn,"SELECT hostname, port, weight, comment FROM runtime_proxysql_servers ORDER BY hostname, port");
				if ( rc_query == 0 ) {
					MYSQL_RES* result = mysql_store_result(conn);
					if (!peer_resultset_ok(result, 4, "runtime_proxysql_servers", hostname, port)) {
						mysql_free_result(result);
						metrics.p_counter_array[p_cluster_counter::pulled_proxysql_servers_failure]->Increment();
						fetch_failed = true;
						goto __exit_pull_proxysql_servers_from_peer;
					}
					uint64_t proxy_servers_hash = mysql_raw_checksum(result);
					const string computed_cks { get_checksum_from_hash(proxy_servers_hash) };
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching ProxySQL Servers from peer %s:%d completed. Computed checksum: %s\n", hostname, port, computed_cks.c_str());
					proxy_info("Cluster: Fetching ProxySQL Servers from peer %s:%d completed. Computed checksum: %s\n", hostname, port, computed_cks.c_str());

					if (computed_cks == expected_checksum) {
						mysql_data_seek(result,0);
						GloAdmin->admindb->execute("DELETE FROM proxysql_servers");
						auto execute = [&](const char *sql, auto bind) {
							auto [rc, statement_unique] = GloAdmin->admindb->prepare_v2(sql);
							ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
							bind(statement_unique.get());
							char *error = NULL;
							int cols = 0;
							int affected_rows = 0;
							SQLite3_result *resultset = GloAdmin->admindb->execute_prepared(statement_unique.get(), &error, &cols, &affected_rows);
							if (error) {
								proxy_error("SQLITE error: %s --- %s\n", error, sql);
								free(error);
							}
							return resultset;
						};
						while (MYSQL_ROW row = mysql_fetch_row(result)) {
							execute(
								"INSERT INTO proxysql_servers (hostname, port, weight, comment) VALUES (?1, ?2, ?3, ?4)",
								[&](sqlite3_stmt *statement) {
									int rc = (*proxy_sqlite3_bind_text)(statement, 1, row[0], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 2, atol(row[1])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_int64)(statement, 3, atol(row[2])); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
									rc = (*proxy_sqlite3_bind_text)(statement, 4, row[3], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
							}
							);
						}

						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Dumping fetched 'proxysql_servers'\n");
						proxy_info("Dumping fetched 'proxysql_servers'\n");
						char *error = NULL;
						int cols = 0;
						int affected_rows = 0;
						SQLite3_result *resultset = NULL;
						GloAdmin->admindb->execute_statement((char *)"SELECT * FROM proxysql_servers", &error, &cols, &affected_rows, &resultset);
						resultset->dump_to_stderr();
						delete resultset;

						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading to runtime ProxySQL Servers from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: Loading to runtime ProxySQL Servers from peer %s:%d\n", hostname, port);
						GloAdmin->load_proxysql_servers_to_runtime(false, expected_checksum, epoch);
						if (GloProxyCluster->cluster_proxysql_servers_save_to_disk == true) {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk ProxySQL Servers from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: Saving to disk ProxySQL Servers from peer %s:%d\n", hostname, port);
							GloAdmin->flush_GENERIC__from_to("proxysql_servers","memory_to_disk");
						} else {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "NOT saving to disk ProxySQL Servers from peer %s:%d\n", hostname, port);
							proxy_info("Cluster: NOT saving to disk ProxySQL Servers from peer %s:%d\n", hostname, port);
						}
						metrics.p_counter_array[p_cluster_counter::pulled_proxysql_servers_success]->Increment();
					} else {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching ProxySQL Servers from peer %s:%d failed: Checksum changed from %s to %s\n",
							hostname, port, expected_checksum.c_str(), computed_cks.c_str());
						proxy_info(
							"Cluster: Fetching ProxySQL Servers from peer %s:%d failed: Checksum changed from %s to %s\n",
							hostname, port, expected_checksum.c_str(), computed_cks.c_str()
						);
						metrics.p_counter_array[p_cluster_counter::pulled_proxysql_servers_failure]->Increment();
						fetch_failed = true;
					}
					mysql_free_result(result);
				} else {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching ProxySQL Servers from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
					proxy_info("Cluster: Fetching ProxySQL Servers from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
					metrics.p_counter_array[p_cluster_counter::pulled_proxysql_servers_failure]->Increment();
					fetch_failed = true;
				}
			} else {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching ProxySQL Servers from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching ProxySQL Servers from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_proxysql_servers_failure]->Increment();
				fetch_failed = true;
			}
		}
__exit_pull_proxysql_servers_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (ip_address)
			free(ip_address);
	}
	pthread_mutex_unlock(&GloProxyCluster->update_proxysql_servers_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

/**
 * @brief Pulls PostgreSQL users configuration from a cluster peer node.
 *
 * This function fetches PostgreSQL users from a peer ProxySQL instance when the peer's
 * checksum differs from the local checksum and the difference exceeds the configured
 * threshold (cluster_pgsql_users_diffs_before_sync). It retrieves PostgreSQL user credentials
 * including usernames, passwords, and connection settings for PostgreSQL authentication.
 *
 * The function performs the following steps:
 * 1. Identifies the optimal peer to sync from using get_peer_to_sync_pgsql_users()
 * 2. Establishes a MySQL connection to the peer's admin interface
 * 3. Executes CLUSTER_QUERY_PGSQL_USERS to fetch user configuration
 * 4. Computes checksums for the fetched data using PostgreSQL authentication logic
 * 5. Validates checksums match the expected values
 * 6. Loads the users to runtime via init_pgsql_users()
 * 7. Optionally saves configuration to disk if cluster_pgsql_users_save_to_disk is enabled
 *
 * This function provides PostgreSQL-specific cluster synchronization for user credentials,
 * ensuring consistent PostgreSQL authentication across all cluster nodes.
 *
 * @param expected_checksum The expected checksum of the PostgreSQL users on the peer
 * @param epoch The epoch timestamp of the PostgreSQL users on the peer
 *
 * @note This function is thread-safe and reuses the update_mysql_users_mutex
 * @note The function will sleep(1) if the fetch operation fails to prevent busy loops
 * @see get_peer_to_sync_pgsql_users()
 * @see CLUSTER_QUERY_PGSQL_USERS
 * @see init_pgsql_users()
 * @see get_pgsql_users_checksum()
 */
void ProxySQL_Cluster::pull_pgsql_users_from_peer(const std::string& expected_checksum, const time_t epoch) {
	char * hostname = NULL;
	char * ip_address = NULL;
	uint16_t port = 0;
	bool fetch_failed = false;
	// Reuse MySQL mutex: pgsql and mysql pulls are sequential (triggered by the same
	// monitoring thread), so sharing the mutex avoids adding new lock dependencies.
	pthread_mutex_lock(&GloProxyCluster->update_mysql_users_mutex);
	nodes.get_peer_to_sync_pgsql_users(&hostname, &port, &ip_address);
	if (hostname) {
		cluster_creds_t creds {};

		MYSQL *conn = mysql_init(NULL);
		if (conn==NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_pgsql_users_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Users from peer %s:%d started. Expected checksum: %s\n", hostname, port, expected_checksum.c_str());
			proxy_info("Cluster: Fetching PostgreSQL Users from peer %s:%d started. Expected checksum: %s\n", hostname, port, expected_checksum.c_str());

			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);
			if (rc_conn == nullptr) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Users from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching PostgreSQL Users from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_users_failure]->Increment();
				fetch_failed = true;
				goto __exit_pull_pgsql_users_from_peer;
			}

			MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

			int rc_query = mysql_query(conn, CLUSTER_QUERY_PGSQL_USERS);
			if (rc_query == 0) {
				MYSQL_RES* pgsql_users_result = mysql_store_result(conn);
				if (!peer_resultset_ok(pgsql_users_result, 11, CLUSTER_QUERY_PGSQL_USERS, hostname, port, { 0, 2, 3, 4, 5, 6, 7, 8, 9, 10 })) {
					mysql_free_result(pgsql_users_result);
					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_users_failure]->Increment();
					fetch_failed = true;
					goto __exit_pull_pgsql_users_from_peer;
				}
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Users from peer %s:%d completed\n", hostname, port);
				proxy_info("Cluster: Fetching PostgreSQL Users from peer %s:%d completed\n", hostname, port);

				unique_ptr<SQLite3_result> pgsql_users_resultset { nullptr };
				const uint64_t users_raw_checksum = get_pgsql_users_checksum(pgsql_users_result, pgsql_users_resultset);
				const string computed_checksum { get_checksum_from_hash(users_raw_checksum) };
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Computed checksum for PostgreSQL Users from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());
				proxy_info("Cluster: Computed checksum for PostgreSQL Users from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());

				if (expected_checksum == computed_checksum) {
					update_pgsql_users(pgsql_users_result);
					mysql_free_result(pgsql_users_result);

					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading to runtime PostgreSQL Users from peer %s:%d\n", hostname, port);
					proxy_info("Cluster: Loading to runtime PostgreSQL Users from peer %s:%d\n", hostname, port);

					GloAdmin->init_pgsql_users(std::move(pgsql_users_resultset), expected_checksum, epoch);
					if (GloProxyCluster->cluster_pgsql_users_save_to_disk == true) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk PostgreSQL Users from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: Saving to disk PostgreSQL Users from peer %s:%d\n", hostname, port);
						GloAdmin->flush_pgsql_users__from_memory_to_disk();
					} else {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "NOT saving to disk PostgreSQL Users from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: NOT saving to disk PostgreSQL Users from peer %s:%d\n", hostname, port);
					}

					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_users_success]->Increment();
				} else {
					if (pgsql_users_result) {
						mysql_free_result(pgsql_users_result);
					}

					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Users from peer %s:%d failed: Checksum changed from %s to %s\n",
						hostname, port, expected_checksum.c_str(), computed_checksum.c_str());
					proxy_info(
						"Cluster: Fetching PostgreSQL Users from peer %s:%d failed: Checksum changed from %s to %s\n",
						hostname, port, expected_checksum.c_str(), computed_checksum.c_str()
					);
					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_users_failure]->Increment();
					fetch_failed = true;
				}
			} else {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Users from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching PostgreSQL Users from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_users_failure]->Increment();
				fetch_failed = true;
			}
		}
__exit_pull_pgsql_users_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (ip_address)
			free(ip_address);
	}
	pthread_mutex_unlock(&GloProxyCluster->update_mysql_users_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

void ProxySQL_Cluster::pull_pgsql_variables_from_peer(const std::string& expected_checksum, const time_t epoch) {
	char * hostname = NULL;
	char * ip_address = NULL;
	uint16_t port = 0;
	bool fetch_failed = false;
	pthread_mutex_lock(&GloProxyCluster->update_mysql_variables_mutex); // Reuse mysql_variables mutex for pgsql_variables
	nodes.get_peer_to_sync_pgsql_variables(&hostname, &port, &ip_address);
	if (hostname) {
		cluster_creds_t creds {};

		MYSQL *conn = mysql_init(NULL);
		if (conn==NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_pgsql_variables_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Variables from peer %s:%d started. Expected checksum: %s\n", hostname, port, expected_checksum.c_str());
			proxy_info("Cluster: Fetching PostgreSQL Variables from peer %s:%d started. Expected checksum: %s\n", hostname, port, expected_checksum.c_str());

			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);
			if (rc_conn == nullptr) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Variables from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching PostgreSQL Variables from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_variables_failure]->Increment();
				fetch_failed = true;
				goto __exit_pull_pgsql_variables_from_peer;
			}

			MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

			int rc_query = mysql_query(conn, CLUSTER_QUERY_PGSQL_VARIABLES);
			if (rc_query == 0) {
				MYSQL_RES* pgsql_variables_result = mysql_store_result(conn);
				if (!peer_resultset_ok(pgsql_variables_result, 2, CLUSTER_QUERY_PGSQL_VARIABLES, hostname, port)) {
					mysql_free_result(pgsql_variables_result);
					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_variables_failure]->Increment();
					fetch_failed = true;
					goto __exit_pull_pgsql_variables_from_peer;
				}
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Variables from peer %s:%d completed\n", hostname, port);
				proxy_info("Cluster: Fetching PostgreSQL Variables from peer %s:%d completed\n", hostname, port);

				uint64_t pgsql_variables_hash = mysql_raw_checksum(pgsql_variables_result);
				const string computed_checksum { get_checksum_from_hash(pgsql_variables_hash) };
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Computed checksum for PostgreSQL Variables from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());
				proxy_info("Cluster: Computed checksum for PostgreSQL Variables from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());

				if (expected_checksum == computed_checksum) {
					// Clear existing pgsql variables
					string d_query;
					string_format("DELETE FROM global_variables WHERE variable_name LIKE '%s-%%'", d_query, "pgsql");
					if (GloVars.cluster_sync_interfaces == false) {
						d_query += " AND variable_name NOT IN " + string(CLUSTER_SYNC_INTERFACES_PGSQL);
					}
					GloAdmin->admindb->execute(d_query.c_str());

					// Insert new pgsql variables
					MYSQL_ROW row;
					char *q = (char *)"INSERT OR REPLACE INTO global_variables (variable_name, variable_value) VALUES (?1 , ?2)";
					auto [rc1, statement1_unique] = GloAdmin->admindb->prepare_v2(q);
					ASSERT_SQLITE_OK(rc1, GloAdmin->admindb);
					sqlite3_stmt *statement1 = statement1_unique.get();
					int rc;

					while ((row = mysql_fetch_row(pgsql_variables_result))) {
						rc=(*proxy_sqlite3_bind_text)(statement1, 1, row[0], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // variable_name
						rc=(*proxy_sqlite3_bind_text)(statement1, 2, row[1], -1, SQLITE_TRANSIENT); ASSERT_SQLITE_OK(rc, GloAdmin->admindb); // variable_value

						SAFE_SQLITE3_STEP2(statement1);
						rc=(*proxy_sqlite3_clear_bindings)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
						rc=(*proxy_sqlite3_reset)(statement1); ASSERT_SQLITE_OK(rc, GloAdmin->admindb);
					}

					mysql_free_result(pgsql_variables_result);

					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading to runtime PostgreSQL Variables from peer %s:%d\n", hostname, port);
					proxy_info("Cluster: Loading to runtime PostgreSQL Variables from peer %s:%d\n", hostname, port);

					GloAdmin->load_pgsql_variables_to_runtime(expected_checksum, epoch);

					if (GloProxyCluster->cluster_pgsql_variables_save_to_disk == true) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk PostgreSQL Variables from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: Saving to disk PostgreSQL Variables from peer %s:%d\n", hostname, port);
						GloAdmin->flush_pgsql_variables__from_memory_to_disk();
					} else {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "NOT saving to disk PostgreSQL Variables from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: NOT saving to disk PostgreSQL Variables from peer %s:%d\n", hostname, port);
					}

					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_variables_success]->Increment();
				} else {
					if (pgsql_variables_result) {
						mysql_free_result(pgsql_variables_result);
					}

					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Variables from peer %s:%d failed: Checksum changed from %s to %s\n",
						hostname, port, expected_checksum.c_str(), computed_checksum.c_str());
					proxy_info(
						"Cluster: Fetching PostgreSQL Variables from peer %s:%d failed: Checksum changed from %s to %s\n",
						hostname, port, expected_checksum.c_str(), computed_checksum.c_str()
					);
					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_variables_failure]->Increment();
					fetch_failed = true;
				}
			} else {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Variables from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching PostgreSQL Variables from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_variables_failure]->Increment();
				fetch_failed = true;
			}
		}
__exit_pull_pgsql_variables_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (ip_address)
			free(ip_address);
	}
	pthread_mutex_unlock(&GloProxyCluster->update_mysql_variables_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

/**
 * @brief Pulls PostgreSQL query rules configuration from a cluster peer node.
 *
 * This function fetches PostgreSQL query rules from a peer ProxySQL instance when the peer's
 * checksum differs from the local checksum and the difference exceeds the configured
 * threshold (cluster_pgsql_query_rules_diffs_before_sync). It retrieves both regular query
 * rules and fast routing rules, providing PostgreSQL-specific cluster synchronization.
 *
 * The function performs the following steps:
 * 1. Identifies the optimal peer to sync from using get_peer_to_sync_pgsql_query_rules()
 * 2. Establishes a MySQL connection to the peer's admin interface
 * 3. Executes CLUSTER_QUERY_PGSQL_QUERY_RULES and CLUSTER_QUERY_PGSQL_QUERY_RULES_FAST_ROUTING
 * 4. Computes checksums for the fetched data using the same combined resultset hash as runtime loading
 * 5. Validates checksums match the expected values
 * 6. Loads the query rules to runtime via load_pgsql_query_rules_to_runtime()
 * 7. Optionally saves configuration to disk if cluster_pgsql_query_rules_save_to_disk is enabled
 *
 * This function implements the same synchronization pattern as MySQL query rules but
 * for PostgreSQL-specific tables and query rule processing.
 *
 * @param expected_checksum The expected checksum of the PostgreSQL query rules on the peer
 * @param epoch The epoch timestamp of the PostgreSQL query rules on the peer
 *
 * @note This function is thread-safe and reuses the update_mysql_query_rules_mutex
 * @note The function will sleep(1) if the fetch operation fails to prevent busy loops
 * @see get_peer_to_sync_pgsql_query_rules()
 * @see CLUSTER_QUERY_PGSQL_QUERY_RULES
 * @see CLUSTER_QUERY_PGSQL_QUERY_RULES_FAST_ROUTING
 * @see load_pgsql_query_rules_to_runtime()
 */
void ProxySQL_Cluster::pull_pgsql_query_rules_from_peer(const std::string& expected_checksum, const time_t epoch) {
	char * hostname = NULL;
	char * ip_address = NULL;
	uint16_t port = 0;
	bool fetch_failed = false;
	// Reuse MySQL mutex: pgsql and mysql pulls are sequential (triggered by the same
	// monitoring thread), so sharing the mutex avoids adding new lock dependencies.
	pthread_mutex_lock(&GloProxyCluster->update_mysql_query_rules_mutex);
	nodes.get_peer_to_sync_pgsql_query_rules(&hostname, &port, &ip_address);
	if (hostname) {
		cluster_creds_t creds {};

		MYSQL *conn = mysql_init(NULL);
		if (conn==NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_pgsql_query_rules_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Query Rules from peer %s:%d started. Expected checksum: %s\n", hostname, port, expected_checksum.c_str());
			proxy_info("Cluster: Fetching PostgreSQL Query Rules from peer %s:%d started. Expected checksum: %s\n", hostname, port, expected_checksum.c_str());

			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);
			if (rc_conn == nullptr) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Query Rules from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching PostgreSQL Query Rules from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_query_rules_failure]->Increment();
				fetch_failed = true;
				goto __exit_pull_pgsql_query_rules_from_peer;
			}

			MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

			int rc_query = mysql_query(conn, CLUSTER_QUERY_PGSQL_QUERY_RULES);
			if (rc_query == 0) {
				MYSQL_RES* query_rules_result = mysql_store_result(conn);
				if (query_rules_result == nullptr) {
					proxy_error("mysql_store_result returned NULL for pgsql_query_rules from peer %s:%d\n", hostname, port);
					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_query_rules_failure]->Increment();
					fetch_failed = true;
					goto __exit_pull_pgsql_query_rules_from_peer;
				}
				MYSQL_RES* fast_routing_result = nullptr;

				// Fetch fast routing rules
				int rc_query_fast = mysql_query(conn, CLUSTER_QUERY_PGSQL_QUERY_RULES_FAST_ROUTING);
				if (rc_query_fast == 0) {
					fast_routing_result = mysql_store_result(conn);
					if (fast_routing_result == nullptr) {
						proxy_error("mysql_store_result returned NULL for pgsql_query_rules_fast_routing from peer %s:%d\n", hostname, port);
						mysql_free_result(query_rules_result);
						metrics.p_counter_array[p_cluster_counter::pulled_pgsql_query_rules_failure]->Increment();
						fetch_failed = true;
						goto __exit_pull_pgsql_query_rules_from_peer;
					}
				} else {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Query Rules fast routing from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
					proxy_info("Cluster: Fetching PostgreSQL Query Rules fast routing from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
					if (query_rules_result) {
						mysql_free_result(query_rules_result);
					}
					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_query_rules_failure]->Increment();
					fetch_failed = true;
					goto __exit_pull_pgsql_query_rules_from_peer;
				}

				if (!peer_resultset_ok(query_rules_result, 33, CLUSTER_QUERY_PGSQL_QUERY_RULES, hostname, port, { 0, 3, 10, 30, 31 }) ||
					!peer_resultset_ok(fast_routing_result, 5, CLUSTER_QUERY_PGSQL_QUERY_RULES_FAST_ROUTING, hostname, port)) {
					mysql_free_result(query_rules_result);
					mysql_free_result(fast_routing_result);
					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_query_rules_failure]->Increment();
					fetch_failed = true;
					goto __exit_pull_pgsql_query_rules_from_peer;
				}
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Query Rules from peer %s:%d completed\n", hostname, port);
				proxy_info("Cluster: Fetching PostgreSQL Query Rules from peer %s:%d completed\n", hostname, port);

				std::unique_ptr<SQLite3_result> query_rules_resultset { get_SQLite3_resulset(query_rules_result) };
				std::unique_ptr<SQLite3_result> fast_routing_resultset { get_SQLite3_resulset(fast_routing_result) };

				const uint64_t rules_raw_checksum =
					query_rules_resultset->raw_checksum() + fast_routing_resultset->raw_checksum();

				const string computed_checksum { get_checksum_from_hash(rules_raw_checksum) };
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Computed checksum for PostgreSQL Query Rules from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());
				proxy_info("Cluster: Computed checksum for PostgreSQL Query Rules from peer %s:%d : %s\n", hostname, port, computed_checksum.c_str());

				if (expected_checksum == computed_checksum) {
					mysql_free_result(query_rules_result);
					mysql_free_result(fast_routing_result);

					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading to runtime PostgreSQL Query Rules from peer %s:%d\n", hostname, port);
					proxy_info("Cluster: Loading to runtime PostgreSQL Query Rules from peer %s:%d\n", hostname, port);

					proxysql_admin_global_sql_lock(GloAdmin->sql_query_global_mutex);
					GloAdmin->load_pgsql_query_rules_to_runtime(
						query_rules_resultset.release(),
						fast_routing_resultset.release(),
						expected_checksum,
						epoch
					);
					GloAdmin->save_pgsql_query_rules_from_runtime(false);
					GloAdmin->save_pgsql_query_rules_fast_routing_from_runtime(false);
					if (GloProxyCluster->cluster_pgsql_query_rules_save_to_disk == true) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk PostgreSQL Query Rules from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: Saving to disk PostgreSQL Query Rules from peer %s:%d\n", hostname, port);
						GloAdmin->flush_GENERIC__from_to("pgsql_query_rules", "memory_to_disk");
					} else {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "NOT saving to disk PostgreSQL Query Rules from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: NOT saving to disk PostgreSQL Query Rules from peer %s:%d\n", hostname, port);
					}
					proxysql_admin_global_sql_unlock(GloAdmin->sql_query_global_mutex);

					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_query_rules_success]->Increment();
				} else {
					if (query_rules_result) {
						mysql_free_result(query_rules_result);
					}
					if (fast_routing_result) {
						mysql_free_result(fast_routing_result);
					}

					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Query Rules from peer %s:%d failed: Checksum changed from %s to %s\n",
						hostname, port, expected_checksum.c_str(), computed_checksum.c_str());
					proxy_info(
						"Cluster: Fetching PostgreSQL Query Rules from peer %s:%d failed: Checksum changed from %s to %s\n",
						hostname, port, expected_checksum.c_str(), computed_checksum.c_str()
					);
					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_query_rules_failure]->Increment();
					fetch_failed = true;
				}
			} else {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Query Rules from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching PostgreSQL Query Rules from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_query_rules_failure]->Increment();
				fetch_failed = true;
			}
		}
__exit_pull_pgsql_query_rules_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (ip_address)
			free(ip_address);
	}
	pthread_mutex_unlock(&GloProxyCluster->update_mysql_query_rules_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

/**
 * @brief Pulls runtime PostgreSQL servers configuration from a cluster peer node.
 *
 * This function fetches runtime PostgreSQL servers status from a peer ProxySQL instance when the peer's
 * checksum differs from the local checksum and the difference exceeds the configured
 * threshold. It retrieves the current operational status, health metrics, and runtime statistics
 * for PostgreSQL servers in the cluster.
 *
 * The function performs the following steps:
 * 1. Identifies the optimal peer to sync from using get_peer_to_sync_runtime_pgsql_servers()
 * 2. Establishes a MySQL connection to the peer's admin interface
 * 3. Executes CLUSTER_QUERY_RUNTIME_PGSQL_SERVERS to fetch runtime server status
 * 4. Computes checksum for the fetched data using mysql_raw_checksum()
 * 5. Validates checksum matches the expected value from peer_runtime_pgsql_server.value
 * 6. Loads runtime PostgreSQL servers status into PgHGM and commits runtime state
 * 7. Optionally saves configuration to disk if save settings are enabled
 *
 * Runtime data includes:
 * - Server status (ONLINE, OFFLINE, SHUNNED, etc.)
 * - Current connections and load metrics
 * - Health check results and response times
 * - Error counts and statistics
 *
 * @param peer_runtime_pgsql_server The checksum structure containing expected checksum value and epoch timestamp for runtime PostgreSQL servers
 *
 * @note This function is thread-safe and requires the update_runtime_mysql_servers_mutex to be held (reused for pgsql_servers)
 * @note The function will sleep(1) if the fetch operation fails to prevent busy loops
 * @note The function reuses MySQL servers counters for metrics tracking
 * @note Runtime records are committed through PgHGM::commit(..., only_commit_runtime_pgsql_servers=true)
 * @see get_peer_to_sync_runtime_pgsql_servers()
 * @see CLUSTER_QUERY_RUNTIME_PGSQL_SERVERS
 * @see mysql_raw_checksum()
 * @see get_checksum_from_hash()
 */
void ProxySQL_Cluster::pull_runtime_pgsql_servers_from_peer(const runtime_pgsql_servers_checksum_t& peer_runtime_pgsql_server) {
	char * hostname = NULL;
	char * ip_address = NULL;
	uint16_t port = 0;
	char* peer_runtime_pgsql_servers_checksum = NULL;
	bool fetch_failed = false;
	pthread_mutex_lock(&GloProxyCluster->update_runtime_mysql_servers_mutex); // Reuse mysql_servers mutex for pgsql_servers
	nodes.get_peer_to_sync_runtime_pgsql_servers(&hostname, &port, &peer_runtime_pgsql_servers_checksum, &ip_address);
	if (hostname) {
		cluster_creds_t creds {};

		MYSQL *conn = mysql_init(NULL);
		if (conn==NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_runtime_pgsql_servers_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching Runtime PostgreSQL Servers from peer %s:%d started.\n", hostname, port);
			proxy_info("Cluster: Fetching Runtime PostgreSQL Servers from peer %s:%d started.\n", hostname, port);

			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);
			if (rc_conn == nullptr) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching Runtime PostgreSQL Servers from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching Runtime PostgreSQL Servers from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_servers_failure]->Increment();
				fetch_failed = true;
				goto __exit_pull_runtime_pgsql_servers_from_peer;
			}

			MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

			fetch_query query = {
				CLUSTER_QUERY_RUNTIME_PGSQL_SERVERS,
				p_cluster_counter::metric(-1),
				p_cluster_counter::metric(-1),
				{
					"Cluster: Fetching Runtime PostgreSQL Servers from peer " + string(hostname) + ":" + std::to_string(port) + " completed.",
					"",
					"Cluster: Fetching Runtime PostgreSQL Servers from peer " + string(hostname) + ":" + std::to_string(port) + " failed: "
				}
			};

			MYSQL_RES* result = nullptr;

			const int rc_query = fetch_and_store(conn, query, &result);
			if (rc_query != 0 || !peer_resultset_ok(result, 11, CLUSTER_QUERY_RUNTIME_PGSQL_SERVERS, hostname, port)) {
				mysql_free_result(result);
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_servers_failure]->Increment();
				fetch_failed = true;
				goto __exit_pull_runtime_pgsql_servers_from_peer;
			}

			const uint64_t hash_val = mysql_raw_checksum(result);
			const string computed_checksum = get_checksum_from_hash(hash_val);
			const string expected_runtime_checksum = peer_runtime_pgsql_servers_checksum
				? string(peer_runtime_pgsql_servers_checksum) : peer_runtime_pgsql_server.value;

			if (!expected_runtime_checksum.empty() && computed_checksum == expected_runtime_checksum) {
#ifdef PROXYSQL40
				// Same order as an Admin LOAD: the global Admin SQL mutex, then the
				// servers lock. The pull writes to the shared admin database, including
				// the plugin server-module tables in a transaction. v3.x writes no
				// transaction here and, as in 3.0.11, takes only the servers lock.
				proxysql_admin_global_sql_lock(GloAdmin->sql_query_global_mutex);
#endif /* PROXYSQL40 */
				GloAdmin->pgsql_servers_wrlock();
				std::unique_ptr<SQLite3_result> runtime_pgsql_servers_resultset = get_SQLite3_resulset(result);
#ifdef PROXYSQL40
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Loading runtime_pgsql_servers from peer %s:%d into pgsql_servers_incoming\n", hostname, port);
				proxysql_cluster_install_v1_runtime_post_fetch(
					ProxySQL_ServerProtocol::pgsql, runtime_pgsql_servers_resultset.release(),
					[](SQLite3_result* rows) { PgHGM->servers_add(rows); },
					[&](SQLite3_result* rows, const std::vector<uint32_t>& retained) {
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Updating runtime_pgsql_servers from peer %s:%d\n", hostname, port);
						PgHGM->commit({ rows, { expected_runtime_checksum, peer_runtime_pgsql_server.epoch } }, { nullptr, {} }, true, true, retained, "peer");
					});
				#else
				PgHGM->servers_add(runtime_pgsql_servers_resultset.get());
				PgHGM->commit({ runtime_pgsql_servers_resultset.release(), { expected_runtime_checksum, peer_runtime_pgsql_server.epoch } }, { nullptr, {} }, true, true);
				#endif

				if (!fetch_failed && GloProxyCluster->cluster_pgsql_servers_save_to_disk == true) {
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving Runtime PostgreSQL Servers to Database\n");
					GloAdmin->save_pgsql_servers_runtime_to_database(false);
					proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk PostgreSQL Servers from peer %s:%d\n", hostname, port);
					proxy_info("Cluster: Saving to disk PostgreSQL Servers from peer %s:%d\n", hostname, port);
					GloAdmin->flush_GENERIC__from_to(ClusterModules::PGSQL_SERVERS, "memory_to_disk");
				}
				GloAdmin->pgsql_servers_wrunlock();
#ifdef PROXYSQL40
				proxysql_admin_global_sql_unlock(GloAdmin->sql_query_global_mutex);
#endif /* PROXYSQL40 */
				if (!fetch_failed)
					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_servers_success]->Increment();
			} else {
				proxy_debug(
					PROXY_DEBUG_CLUSTER, 5,
					"Checksum mismatch while syncing Runtime PostgreSQL Servers. Expected: %s, Computed: %s\n",
					expected_runtime_checksum.empty() ? "<empty>" : expected_runtime_checksum.c_str(),
					computed_checksum.c_str()
				);
				proxy_info(
					"Cluster: Checksum mismatch while syncing Runtime PostgreSQL Servers. Expected: %s, Computed: %s\n",
					expected_runtime_checksum.empty() ? "<empty>" : expected_runtime_checksum.c_str(),
					computed_checksum.c_str()
				);
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_servers_failure]->Increment();
				fetch_failed = true;
			}

			if (result) {
				mysql_free_result(result);
				result = nullptr;
			}
		}
__exit_pull_runtime_pgsql_servers_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (ip_address)
			free(ip_address);

		if (peer_runtime_pgsql_servers_checksum)
			free(peer_runtime_pgsql_servers_checksum);
	}
	pthread_mutex_unlock(&GloProxyCluster->update_runtime_mysql_servers_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

/**
 * @brief Pulls PostgreSQL servers v2 configuration from a cluster peer node.
 *
 * This function fetches PostgreSQL servers configuration from a peer ProxySQL instance when the peer's
 * checksum differs from the local checksum and the difference exceeds the configured
 * threshold (cluster_pgsql_servers_diffs_before_sync). It retrieves PostgreSQL server definitions
 * including hostgroup mappings, connection parameters, and server status.
 *
 * The function performs the following steps:
 * 1. Identifies the optimal peer to sync from using get_peer_to_sync_pgsql_servers_v2()
 * 2. Establishes a MySQL connection to the peer's admin interface
 * 3. Executes CLUSTER_QUERY_PGSQL_SERVERS_V2 plus dependent pgsql server tables
 * 4. Computes and validates the combined checksum for pgsql_servers_v2 + dependencies
 * 5. Optionally fetches and validates runtime pgsql servers checksum in the same operation
 * 6. Loads fetched pgsql servers datasets into runtime via load_pgsql_servers_to_runtime()
 * 7. Optionally saves configuration to disk if cluster_pgsql_servers_save_to_disk is enabled
 *
 * @param peer_pgsql_server_v2 The checksum structure containing expected checksum value and epoch timestamp for pgsql_servers_v2
 * @param peer_runtime_pgsql_server The checksum structure containing runtime PostgreSQL servers checksum
 * @param fetch_runtime_pgsql_servers Boolean flag indicating whether to fetch runtime PostgreSQL servers data
 *
 * @note This function is thread-safe and requires the update_mysql_servers_v2_mutex to be held (reused for pgsql_servers_v2)
 * @note The function will sleep(1) if the fetch operation fails to prevent busy loops
 * @note The function reuses MySQL servers counters for metrics tracking
 * @note Runtime data can be fetched and validated in the same operation when requested
 * @see get_peer_to_sync_pgsql_servers_v2()
 * @see CLUSTER_QUERY_PGSQL_SERVERS_V2
 * @see mysql_raw_checksum()
 * @see get_checksum_from_hash()
 */
void ProxySQL_Cluster::pull_pgsql_servers_v2_from_peer(const pgsql_servers_v2_checksum_t& peer_pgsql_server_v2,
	const runtime_pgsql_servers_checksum_t& peer_runtime_pgsql_server, bool fetch_runtime_pgsql_servers) {
	char * hostname = NULL;
	char * ip_address = NULL;
	uint16_t port = 0;
	char* peer_pgsql_servers_v2_checksum = NULL;
	char* peer_runtime_pgsql_servers_checksum = NULL;
	bool fetch_failed = false;
	// Reuse MySQL mutex: pgsql and mysql pulls are sequential (triggered by the same
	// monitoring thread), so sharing the mutex avoids adding new lock dependencies.
	pthread_mutex_lock(&GloProxyCluster->update_mysql_servers_v2_mutex);
	nodes.get_peer_to_sync_pgsql_servers_v2(&hostname, &port, &peer_pgsql_servers_v2_checksum, &peer_runtime_pgsql_servers_checksum, &ip_address);
	if (hostname) {
		cluster_creds_t creds {};

		MYSQL *conn = mysql_init(NULL);
		if (conn==NULL) {
			proxy_error("Unable to run mysql_init()\n");
			goto __exit_pull_pgsql_servers_v2_from_peer;
		}

		creds = GloProxyCluster->get_credentials();
		if (creds.user.size()) { // do not monitor if the username is empty
			// READ/WRITE timeouts were enforced as an attempt to prevent deadlocks in the original
			// implementation. They were proven unnecessary, leaving only 'CONNECT_TIMEOUT'.
			unsigned int timeout = 1;
			mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
			{
				unsigned char val = 1; mysql_options(conn, MYSQL_OPT_SSL_ENFORCE, &val);
				mysql_options(conn, MARIADB_OPT_SSL_KEYLOG_CALLBACK, (void*)proxysql_keylog_write_line_callback);
			}
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Servers v2 from peer %s:%d started.\n", hostname, port);
			proxy_info("Cluster: Fetching PostgreSQL Servers v2 from peer %s:%d started.\n", hostname, port);

			MYSQL* rc_conn = peer_connect(conn, ip_address ? ip_address : hostname, creds, port);
			if (rc_conn == nullptr) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Fetching PostgreSQL Servers v2 from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				proxy_info("Cluster: Fetching PostgreSQL Servers v2 from peer %s:%d failed: %s\n", hostname, port, mysql_error(conn));
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_servers_failure]->Increment();
				fetch_failed = true;
				goto __exit_pull_pgsql_servers_v2_from_peer;
			}

			MySQL_Monitor::update_dns_cache_from_mysql_conn(conn);

			fetch_query queries[] = {
				{
					CLUSTER_QUERY_PGSQL_SERVERS_V2,
					p_cluster_counter::metric(-1),
					p_cluster_counter::metric(-1),
					{
						"Cluster: Fetching PostgreSQL Servers v2 from peer " + string(hostname) + ":" + std::to_string(port) + " completed.",
						"",
						"Cluster: Fetching PostgreSQL Servers v2 from peer " + string(hostname) + ":" + std::to_string(port) + " failed: "
					}
				},
				{
					CLUSTER_QUERY_PGSQL_REPLICATION_HOSTGROUPS,
					p_cluster_counter::metric(-1),
					p_cluster_counter::metric(-1),
					{
						"Cluster: Fetching PostgreSQL Replication Hostgroups from peer " + string(hostname) + ":" + std::to_string(port) + " completed.",
						"",
						"Cluster: Fetching PostgreSQL Replication Hostgroups from peer " + string(hostname) + ":" + std::to_string(port) + " failed: "
					}
				},
				{
					CLUSTER_QUERY_PGSQL_HOSTGROUP_ATTRIBUTES,
					p_cluster_counter::metric(-1),
					p_cluster_counter::metric(-1),
					{
						"Cluster: Fetching PostgreSQL Hostgroup Attributes from peer " + string(hostname) + ":" + std::to_string(port) + " completed.",
						"",
						"Cluster: Fetching PostgreSQL Hostgroup Attributes from peer " + string(hostname) + ":" + std::to_string(port) + " failed: "
					}
				},
				{
					CLUSTER_QUERY_PGSQL_SERVERS_SSL_PARAMS,
					p_cluster_counter::metric(-1),
					p_cluster_counter::metric(-1),
					{
						"Cluster: Fetching PostgreSQL Servers SSL Params from peer " + string(hostname) + ":" + std::to_string(port) + " completed.",
						"",
						"Cluster: Fetching PostgreSQL Servers SSL Params from peer " + string(hostname) + ":" + std::to_string(port) + " failed: "
					}
				}
			};

			std::vector<MYSQL_RES*> results(5, nullptr);
			bool fetching_error = false;
			for (size_t i = 0; i < sizeof(queries) / sizeof(fetch_query); i++) {
				MYSQL_RES* fetch_res = nullptr;
				if (fetch_and_store(conn, queries[i], &fetch_res) == 0) {
					results[i] = fetch_res;
				} else {
					fetching_error = true;
					fetch_failed = true;
					break;
				}
			}

			if (fetching_error == false && fetch_runtime_pgsql_servers == true) {
				fetch_query runtime_query = {
					CLUSTER_QUERY_RUNTIME_PGSQL_SERVERS,
					p_cluster_counter::metric(-1),
					p_cluster_counter::metric(-1),
					{
						"Cluster: Fetching Runtime PostgreSQL Servers from peer " + string(hostname) + ":" + std::to_string(port) + " completed.",
						"",
						"Cluster: Fetching Runtime PostgreSQL Servers from peer " + string(hostname) + ":" + std::to_string(port) + " failed: "
					}
				};

				MYSQL_RES* fetch_res = nullptr;
				if (fetch_and_store(conn, runtime_query, &fetch_res) == 0) {
					results[4] = fetch_res;
				} else {
					fetching_error = true;
					fetch_failed = true;
				}
			}

			if (fetching_error == false && !(
				peer_resultset_ok(results[0], 11, CLUSTER_QUERY_PGSQL_SERVERS_V2, hostname, port) &&
				peer_resultset_ok(results[1], 4, CLUSTER_QUERY_PGSQL_REPLICATION_HOSTGROUPS, hostname, port) &&
				peer_resultset_ok(results[2], 12, CLUSTER_QUERY_PGSQL_HOSTGROUP_ATTRIBUTES, hostname, port) &&
				peer_resultset_ok(results[3], 10, CLUSTER_QUERY_PGSQL_SERVERS_SSL_PARAMS, hostname, port) &&
				(fetch_runtime_pgsql_servers == false || peer_resultset_ok(results[4], 11, CLUSTER_QUERY_RUNTIME_PGSQL_SERVERS, hostname, port)))) {
				fetching_error = true;
			}

			if (fetching_error == false) {
				const string expected_pgsql_v2_checksum = peer_pgsql_servers_v2_checksum
					? string(peer_pgsql_servers_v2_checksum) : peer_pgsql_server_v2.value;
				const uint64_t servers_hash = compute_servers_tables_raw_checksum(results, 4);
				const string computed_pgsql_v2_checksum = get_checksum_from_hash(servers_hash);

				bool runtime_checksum_matches = true;
				string expected_runtime_pgsql_checksum = peer_runtime_pgsql_servers_checksum
					? string(peer_runtime_pgsql_servers_checksum) : peer_runtime_pgsql_server.value;
				string computed_runtime_pgsql_checksum;

				if (fetch_runtime_pgsql_servers == true) {
					if (results[4] == nullptr || expected_runtime_pgsql_checksum.empty()) {
						runtime_checksum_matches = false;
					} else {
						const uint64_t runtime_hash = mysql_raw_checksum(results[4]);
						computed_runtime_pgsql_checksum = get_checksum_from_hash(runtime_hash);
						runtime_checksum_matches = (computed_runtime_pgsql_checksum == expected_runtime_pgsql_checksum);
					}
				}

				if (!expected_pgsql_v2_checksum.empty() &&
					computed_pgsql_v2_checksum == expected_pgsql_v2_checksum &&
					runtime_checksum_matches == true) {
					const runtime_pgsql_servers_checksum_t expected_runtime_pgsql_server {
						expected_runtime_pgsql_checksum, peer_runtime_pgsql_server.epoch
					};
					const pgsql_servers_v2_checksum_t expected_pgsql_server_v2 {
						expected_pgsql_v2_checksum, peer_pgsql_server_v2.epoch
					};

					proxy_info("Cluster: Loading to runtime PostgreSQL Servers from peer %s:%d.\n", hostname, port);
#ifdef PROXYSQL40
					// Same order as an Admin LOAD: the global Admin SQL mutex, then the
					// servers lock. The pull writes to the shared admin database, including
					// the plugin server-module tables in a transaction. v3.x writes no
					// transaction here and, as in 3.0.11, takes only the servers lock.
					proxysql_admin_global_sql_lock(GloAdmin->sql_query_global_mutex);
#endif /* PROXYSQL40 */
					GloAdmin->pgsql_servers_wrlock();
					const incoming_pgsql_servers_t incoming_pgsql_servers { convert_pgsql_servers_resultsets(results) };
					update_pgsql_servers(incoming_pgsql_servers.incoming_pgsql_servers_v2);
					update_pgsql_replication_hostgroups(incoming_pgsql_servers.incoming_replication_hostgroups);
					update_pgsql_hostgroup_attributes(incoming_pgsql_servers.incoming_hostgroup_attributes);
					update_pgsql_servers_ssl_params(incoming_pgsql_servers.incoming_pgsql_servers_ssl_params);
					GloAdmin->load_pgsql_servers_to_runtime(
						incoming_pgsql_servers,
						fetch_runtime_pgsql_servers ? expected_runtime_pgsql_server : runtime_pgsql_servers_checksum_t {},
						expected_pgsql_server_v2
					);

					if (GloProxyCluster->cluster_pgsql_servers_save_to_disk == true) {
						if (fetch_runtime_pgsql_servers == true) {
							proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving Runtime PostgreSQL Servers to Database\n");
							GloAdmin->save_pgsql_servers_runtime_to_database(false);
						}
						proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Saving to disk PostgreSQL Servers from peer %s:%d\n", hostname, port);
						proxy_info("Cluster: Saving to disk PostgreSQL Servers from peer %s:%d\n", hostname, port);
						GloAdmin->flush_GENERIC__from_to(ClusterModules::PGSQL_SERVERS, "memory_to_disk");
					}
					GloAdmin->pgsql_servers_wrunlock();
#ifdef PROXYSQL40
					proxysql_admin_global_sql_unlock(GloAdmin->sql_query_global_mutex);
#endif /* PROXYSQL40 */
					if (!fetch_failed)
						metrics.p_counter_array[p_cluster_counter::pulled_pgsql_servers_success]->Increment();
				} else {
					proxy_debug(
						PROXY_DEBUG_CLUSTER, 5,
						"Checksum mismatch while syncing PostgreSQL Servers. Expected v2: %s, Computed v2: %s, Expected runtime: %s, Computed runtime: %s\n",
						expected_pgsql_v2_checksum.empty() ? "<empty>" : expected_pgsql_v2_checksum.c_str(),
						computed_pgsql_v2_checksum.c_str(),
						expected_runtime_pgsql_checksum.empty() ? "<empty>" : expected_runtime_pgsql_checksum.c_str(),
						computed_runtime_pgsql_checksum.empty() ? "<empty>" : computed_runtime_pgsql_checksum.c_str()
					);
					proxy_info(
						"Cluster: Checksum mismatch while syncing PostgreSQL Servers. Expected v2: %s, Computed v2: %s, Expected runtime: %s, Computed runtime: %s\n",
						expected_pgsql_v2_checksum.empty() ? "<empty>" : expected_pgsql_v2_checksum.c_str(),
						computed_pgsql_v2_checksum.c_str(),
						expected_runtime_pgsql_checksum.empty() ? "<empty>" : expected_runtime_pgsql_checksum.c_str(),
						computed_runtime_pgsql_checksum.empty() ? "<empty>" : computed_runtime_pgsql_checksum.c_str()
					);
					metrics.p_counter_array[p_cluster_counter::pulled_pgsql_servers_failure]->Increment();
					fetch_failed = true;
				}
			} else {
				metrics.p_counter_array[p_cluster_counter::pulled_pgsql_servers_failure]->Increment();
				fetch_failed = true;
			}

			for (MYSQL_RES* result : results) {
				if (result) {
					mysql_free_result(result);
				}
			}
		}
__exit_pull_pgsql_servers_v2_from_peer:
		if (conn) {
			peer_close(conn);
		}
		free(hostname);

		if (ip_address)
			free(ip_address);

		if (peer_pgsql_servers_v2_checksum)
			free(peer_pgsql_servers_v2_checksum);

		if (peer_runtime_pgsql_servers_checksum)
			free(peer_runtime_pgsql_servers_checksum);
	}
	pthread_mutex_unlock(&GloProxyCluster->update_mysql_servers_v2_mutex);
	if (fetch_failed == true) cluster_monitor_sleep_ms(1000);
}

using metric_name = std::string;
using metric_help = std::string;
using metric_tags = std::map<std::string, std::string>;

using cluster_nodes_counter_tuple =
	std::tuple<
		p_cluster_nodes_counter::metric,
		metric_name,
		metric_help,
		metric_tags
	>;

using cluster_nodes_gauge_tuple =
	std::tuple<
		p_cluster_nodes_gauge::metric,
		metric_name,
		metric_help,
		metric_tags
	>;

using cluster_nodes_dyn_counter_tuple =
	std::tuple<
		p_cluster_nodes_dyn_counter::metric,
		metric_name,
		metric_help,
		metric_tags
	>;

using cluster_nodes_dyn_gauge_tuple =
	std::tuple<
		p_cluster_nodes_dyn_gauge::metric,
		metric_name,
		metric_help,
		metric_tags
	>;

using cluster_nodes_counter_vector = std::vector<cluster_nodes_counter_tuple>;
using cluster_nodes_gauge_vector = std::vector<cluster_nodes_gauge_tuple>;
using cluster_nodes_dyn_counter_vector = std::vector<cluster_nodes_dyn_counter_tuple>;
using cluster_nodes_dyn_gauge_vector = std::vector<cluster_nodes_dyn_gauge_tuple>;

const std::tuple<
	cluster_nodes_counter_vector,
	cluster_nodes_gauge_vector,
	cluster_nodes_dyn_counter_vector,
	cluster_nodes_dyn_gauge_vector
>
cluster_nodes_metrics_map = std::make_tuple(
	cluster_nodes_counter_vector{},
	cluster_nodes_gauge_vector {},
	cluster_nodes_dyn_counter_vector {
		std::make_tuple (
			p_cluster_nodes_dyn_counter::proxysql_servers_checksums_version_total,
			"proxysql_servers_checksums_version_total",
			"Number of times the configuration has been loaded locally.",
			metric_tags {}
		),
		std::make_tuple (
			p_cluster_nodes_dyn_counter::proxysql_servers_metrics_uptime_s,
			"proxysql_servers_metrics_uptime_s_total",
			"Current uptime of the Cluster node, in seconds.",
			metric_tags {}
		),
		std::make_tuple (
			p_cluster_nodes_dyn_counter::proxysql_servers_metrics_queries,
			"proxysql_servers_metrics_queries_total",
			"Number of queries the Cluster node has processed.",
			metric_tags {}
		),
		std::make_tuple (
			p_cluster_nodes_dyn_counter::proxysql_servers_metrics_client_conns_created,
			"proxysql_servers_metrics_client_conns_created_total",
			"Number of frontend client connections created over time on the Cluster node.",
			metric_tags {}
		),
	},
	cluster_nodes_dyn_gauge_vector {
		std::make_tuple (
			p_cluster_nodes_dyn_gauge::proxysql_servers_checksums_epoch,
			"proxysql_servers_checksums_epoch",
			"Time at which this configuration was created (locally or imported).",
			metric_tags {}
		),
		std::make_tuple (
			p_cluster_nodes_dyn_gauge::proxysql_servers_checksums_changed_at,
			"proxysql_servers_checksums_changed_at",
			"Time at which this configuration was loaded locally.",
			metric_tags {}
		),
		std::make_tuple (
			p_cluster_nodes_dyn_gauge::proxysql_servers_checksums_updated_at,
			"proxysql_servers_checksums_updated_at",
			"Last time local ProxySQL checked the checksum of a remote instance.",
			metric_tags {}
		),
		std::make_tuple (
			p_cluster_nodes_dyn_gauge::proxysql_servers_checksums_diff_check,
			"proxysql_servers_checksums_diff_check",
			"Number of checks in a row in which it was detected that remote conf is different than local one.",
			metric_tags {}
		),
		std::make_tuple (
			p_cluster_nodes_dyn_gauge::proxysql_servers_metrics_weight,
			"proxysql_servers_metrics_weight",
			"Weight of the Cluster node, defined in the proxysql_servers table",
			metric_tags {}
		),
		std::make_tuple (
			p_cluster_nodes_dyn_gauge::proxysql_servers_metrics_response_time_ms,
			"proxysql_servers_metrics_response_time_ms",
			"Latest time to respond to Cluster checks, in milliseconds.",
			metric_tags {}
		),
		std::make_tuple (
			p_cluster_nodes_dyn_gauge::proxysql_servers_metrics_last_check_ms,
			"proxysql_servers_metrics_last_check_ms",
			"Latest time to process Cluster checks, in milliseconds",
			metric_tags {}
		),
		std::make_tuple (
			p_cluster_nodes_dyn_gauge::proxysql_servers_metrics_client_conns_connected,
			"proxysql_servers_metrics_client_conns_connected_total",
			"Number of frontend client connections currently open on the Cluster node.",
			metric_tags {}
		),
#ifdef PROXYSQL40
		std::make_tuple (
			p_cluster_nodes_dyn_gauge::proxysql_servers_alive,
			"proxysql_servers_alive",
			"1 when the peer answered the cluster liveness poll within admin-cluster_leader_node_timeout_ms, 0 otherwise.",
			metric_tags {}
		),
#endif /* PROXYSQL40 */
	}
);

ProxySQL_Cluster_Nodes::ProxySQL_Cluster_Nodes() {
	pthread_mutex_init(&mutex,NULL);

	init_prometheus_dyn_counter_array<cluster_nodes_metrics_map_idx, p_cluster_nodes_dyn_counter>(
		cluster_nodes_metrics_map, this->metrics.p_dyn_counter_array
	);
	init_prometheus_dyn_gauge_array<cluster_nodes_metrics_map_idx, p_cluster_nodes_dyn_gauge>(
		cluster_nodes_metrics_map, this->metrics.p_dyn_gauge_array
	);
}

void ProxySQL_Cluster_Nodes::set_all_inactive() {
	for( std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator it = umap_proxy_nodes.begin(); it != umap_proxy_nodes.end(); ) {
		ProxySQL_Node_Entry *node = it->second;
		node->set_active(false);
		it++;
	}
}

void ProxySQL_Cluster_Nodes::remove_inactives() {
	for( std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator it = umap_proxy_nodes.begin(); it != umap_proxy_nodes.end(); ) {
		ProxySQL_Node_Entry *node = it->second;
		if (node->get_active() == false) {
			delete node;
			it = umap_proxy_nodes.erase(it);
		} else {
			it++;
		}
	}
}

ProxySQL_Cluster_Nodes::~ProxySQL_Cluster_Nodes() {
	for( std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator it = umap_proxy_nodes.begin(); it != umap_proxy_nodes.end(); ) {
		ProxySQL_Node_Entry *node = it->second;
		delete node;
		it = umap_proxy_nodes.erase(it);
	}
}

uint64_t ProxySQL_Cluster_Nodes::generate_hash(char *_hostname, uint16_t _port) {
	uint64_t hash_ = generate_hash_proxysql_node(_hostname, _port);
	return hash_;
}

void ProxySQL_Cluster_Nodes::load_servers_list(SQLite3_result *resultset, bool _lock) {
	if (_lock)
		pthread_mutex_lock(&mutex);
	set_all_inactive();
	for (std::vector<SQLite3_row *>::iterator it = resultset->rows.begin() ; it != resultset->rows.end(); ++it) {
		SQLite3_row *r=*it;
		ProxySQL_Node_Entry *node = NULL;
		char * h_ = r->fields[0];
		uint16_t p_ = atoi(r->fields[1]);
#ifdef PROXYSQL40
		uint64_t w_ = strtoull(r->fields[2], nullptr, 10);
#else
		uint64_t w_ = atoi(r->fields[2]);
#endif /* PROXYSQL40 */
		char * c_ = r->fields[3];
		uint64_t hash_ = generate_hash(h_, p_);
		std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator ite = umap_proxy_nodes.find(hash_);
		if (ite == umap_proxy_nodes.end()) {
			node = new ProxySQL_Node_Entry(h_, p_, w_ , c_);
			node->set_active(true);
			umap_proxy_nodes.insert(std::make_pair(hash_, node));

			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Added new peer %s:%d\n", h_, p_);

			ProxySQL_Node_Address * a = new ProxySQL_Node_Address(h_, p_, node->get_ipaddress());
			pthread_attr_t attr;
			pthread_attr_init(&attr);
			pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
			ProxySQL_Cluster::monitor_threads_active.fetch_add(1);
			if (pthread_create(&a->thrid, &attr, ProxySQL_Cluster_Monitor_thread, (void *)a) != 0) {
				// LCOV_EXCL_START
				proxy_error("Thread creation\n");
				assert(0);
				// LCOV_EXCL_STOP
			}
			//pthread_create(&a->thrid, NULL, ProxySQL_Cluster_Monitor_thread, (void *)a);
			//pthread_detach(a->thrid);
		} else {
			node = ite->second;
			node->resolve_hostname();
			node->set_active(true);
			node->set_weight(w_);
			node->set_comment(c_);

			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Peer %s:%d already exists. Updating it\n", h_, p_);
		}
	}
	remove_inactives();
	if (_lock)
		pthread_mutex_unlock(&mutex);
}

// if it returns false , the node doesn't exist anymore and the monitor should stop
bool ProxySQL_Cluster_Nodes::Update_Node_Checksums(char * _h, uint16_t _p, MYSQL_RES *_r) {
	bool ret = false;
	uint64_t hash_ = generate_hash(_h, _p);
	pthread_mutex_lock(&mutex);
	std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator ite = umap_proxy_nodes.find(hash_);
	if (ite != umap_proxy_nodes.end()) {
		ProxySQL_Node_Entry * node = ite->second;
		node->set_checksums(_r);
		ret = true;
	}
	pthread_mutex_unlock(&mutex);
	return ret;
}
// if it returns true , the checksum changed
#ifdef PROXYSQL40
bool ProxySQL_Cluster_Nodes::Update_Global_Checksum(char * _h, uint16_t _p, MYSQL_RES *_r, unsigned long long response_time_us) {
#else
bool ProxySQL_Cluster_Nodes::Update_Global_Checksum(char * _h, uint16_t _p, MYSQL_RES *_r) {
#endif
	bool ret = true;
	uint64_t hash_ = generate_hash(_h, _p);
	pthread_mutex_lock(&mutex);
	// Apply a reset requested by Reset_Global_Checksums(true) before comparing,
	// so the comparison below sees the reset values for every peer.
	if (global_checksums_reset_pending.exchange(false)) {
		Reset_Global_Checksums(false);
	}
	std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator ite = umap_proxy_nodes.find(hash_);
	if (ite != umap_proxy_nodes.end()) {
		ProxySQL_Node_Entry * node = ite->second;
		MYSQL_ROW row;
		//time_t now = time(NULL);
		//pthread_mutex_lock(&GloVars.checksum_mutex);
		while ((row = mysql_fetch_row(_r))) {
			unsigned long long v = atoll(row[0]);
			if (v == node->global_checksum) {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Global checksum 0x%llX for peer %s:%d matches\n", v, node->get_hostname(), node->get_port());
				ret = false;
			} else {
				proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Global checksum for peer %s:%d is different from fetched one. Local checksum:[0x%lX] Fetched checksum:[0x%llX]\n", node->get_hostname(), node->get_port(), node->global_checksum, v);
				node->global_checksum = v;
#ifdef PROXYSQL40
				node->global_version++;
#endif /* PROXYSQL40 */
			}
		}
		//pthread_mutex_unlock(&GloVars.checksum_mutex);
#ifdef PROXYSQL40
		node->last_success_at_us = monotonic_time();
		node->checks_ok++;
		if (response_time_us) node->get_metrics_curr()->response_time_us = response_time_us;
#endif /* PROXYSQL40 */
	}
	pthread_mutex_unlock(&mutex);
	return ret;
}

// 'lock' is false only when the caller already holds 'mutex' (the Cluster's
// own admin variables pull); the reset is then applied immediately.
//
// With 'lock' true the caller is an Admin session running LOAD ADMIN
// VARIABLES TO RUNTIME: it holds 'sql_query_global_mutex' and the Admin
// rwlock. It must not wait for 'mutex' here: a Cluster peer thread holds
// 'mutex' across ProxySQL_Node_Entry::set_checksums(), whose query rules pulls
// (and, on v4.0, servers pulls) take 'sql_query_global_mutex' after the peer
// fetch, so waiting would close an ABBA cycle. Releasing the global mutex around the wait is not
// an option either, since the Admin rwlock would stay held and other Admin
// sessions take it after the global mutex. Instead the request is recorded
// and applied by the next Update_Global_Checksum(), under 'mutex', before it
// compares the peer's global checksum. 'global_checksum' is only read there,
// so the observable effect (the next check of every peer fetches the full
// checksums) is unchanged.
void ProxySQL_Cluster_Nodes::Reset_Global_Checksums(bool lock) {
	if (lock) {
		global_checksums_reset_pending.store(true);
		return;
	}

	for (auto& proxy_node_entry : umap_proxy_nodes) {
		proxy_node_entry.second->global_checksum = 0;
	}
}

void ProxySQL_Node_Entry::set_metrics(MYSQL_RES *_r, unsigned long long _response_time) {
	MYSQL_ROW row;
	metrics_idx_prev = metrics_idx;
	metrics_idx++;
	if (metrics_idx == PROXYSQL_NODE_METRICS_LEN) {
		metrics_idx = 0;
	}
	ProxySQL_Node_Metrics *m = metrics[metrics_idx];
	m->reset();
	m->read_time_us = monotonic_time();
	m->response_time_us = _response_time;
	while ((row = mysql_fetch_row(_r))) {
		char c = row[0][0];
		switch (c) {
			case 'C':
				if (strcmp(row[0],"Client_Connections_connected")==0) {
					m->Client_Connections_connected = atoll(row[1]);
					break;
				}
				if (strcmp(row[0],"Client_Connections_created")==0) {
					m->Client_Connections_created = atoll(row[1]);
					break;
				}
				break;
			case 'P':
				if (strcmp(row[0],"ProxySQL_Uptime")==0) {
					m->ProxySQL_Uptime = atoll(row[1]);
				}
				break;
			case 'Q':
				if (strcmp(row[0],"Questions")==0) {
					m->Questions = atoll(row[1]);
				}
				break;
			case 'S':
				if (strcmp(row[0],"Servers_table_version")==0) {
					m->Servers_table_version = atoll(row[1]);
				}
				break;
			default:
				break;
		}
	}
}

// if it returns false , the node doesn't exist anymore and the monitor should stop
bool ProxySQL_Cluster_Nodes::Update_Node_Metrics(char * _h, uint16_t _p, MYSQL_RES *_r, unsigned long long _response_time) {
	bool ret = false;
	uint64_t hash_ = generate_hash(_h, _p);
	pthread_mutex_lock(&mutex);
	std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator ite = umap_proxy_nodes.find(hash_);
	if (ite != umap_proxy_nodes.end()) {
		ProxySQL_Node_Entry * node = ite->second;
		if (_r) {
			node->set_metrics(_r, _response_time);
		} else {
			// if _r is NULL, this function is being called only to verify if
			// the node should still be checked or not
			// see bug #1323
		}
		ret = true;
	}
	pthread_mutex_unlock(&mutex);
	return ret;
#ifdef PROXYSQL40
}

void ProxySQL_Cluster_Nodes::Update_Node_UUID(char * _hostname, uint16_t _port, const char * _uuid) {
	uint64_t hash_ = generate_hash(_hostname, _port);
	pthread_mutex_lock(&mutex);
	auto ite = umap_proxy_nodes.find(hash_);
	if (ite != umap_proxy_nodes.end()) {
		ite->second->set_uuid(_uuid);
	}
	pthread_mutex_unlock(&mutex);
}

void ProxySQL_Cluster_Nodes::Update_Node_Failure(char * _hostname, uint16_t _port) {
	uint64_t hash_ = generate_hash(_hostname, _port);
	pthread_mutex_lock(&mutex);
	auto ite = umap_proxy_nodes.find(hash_);
	if (ite != umap_proxy_nodes.end()) {
		ite->second->checks_err++;
	}
	pthread_mutex_unlock(&mutex);
#endif /* PROXYSQL40 */
}

void ProxySQL_Cluster_Nodes::get_peer_to_sync_mysql_query_rules(char **host, uint16_t *port, char** ip_address) {
	get_peer_to_sync_variables_module("mysql_query_rules", host, port, ip_address, nullptr, nullptr);
}

void ProxySQL_Cluster_Nodes::get_peer_to_sync_runtime_mysql_servers(char **host, uint16_t *port, char **peer_checksum, char** ip_address) {
	get_peer_to_sync_variables_module("runtime_mysql_servers", host, port, ip_address, peer_checksum, nullptr);
}

void ProxySQL_Cluster_Nodes::get_peer_to_sync_mysql_servers_v2(char** host, uint16_t* port,
	char** peer_mysql_servers_v2_checksum, char** peer_runtime_mysql_servers_checksum, char** ip_address) {
	get_peer_to_sync_variables_module("mysql_servers_v2", host, port, ip_address, peer_mysql_servers_v2_checksum, peer_runtime_mysql_servers_checksum);
}

void ProxySQL_Cluster_Nodes::get_peer_to_sync_mysql_users(char **host, uint16_t *port, char** ip_address) {
	get_peer_to_sync_variables_module("mysql_users", host, port, ip_address, nullptr, nullptr);
}

/**
 * @brief Unified function to find optimal peer for sync operations
 *
 * Data-driven implementation that replaces separate functions for various modules.
 * Uses module configuration to determine:
 * - Which cluster variable to check for diff threshold
 * - Which checksum field to examine in each node
 * - Whether to return checksum data
 * - Module name for debug logging
 *
 * @param module_name The name of the module ("mysql_query_rules", "mysql_users", "proxysql_servers",
 *                     "pgsql_users", "pgsql_query_rules", "runtime_mysql_servers", "runtime_pgsql_servers",
 *                     "mysql_servers_v2", "pgsql_servers_v2", "mysql_variables", "admin_variables",
 *                     "ldap_variables", "pgsql_variables")
 * @param host Pointer to store the selected peer's hostname
 * @param port Pointer to store the selected peer's port
 * @param ip_address Pointer to store the selected peer's IP address
 * @param peer_checksum Optional: pointer to store checksum (NULL if not needed)
 * @param peer_secondary_checksum Optional: pointer to store secondary checksum for V2 functions (NULL if not needed)
 */
void ProxySQL_Cluster_Nodes::get_peer_to_sync_variables_module(const char* module_name, char **host, uint16_t *port, char** ip_address, char **peer_checksum, char **peer_secondary_checksum) {
	// Data-driven mapping of module names to their cluster configurations
	struct ModuleConfig {
		const char* name;
		std::atomic<int> ProxySQL_Cluster::*diff_member;
		std::function<ProxySQL_Checksum_Value_2*(ProxySQL_Node_Entry*)> checksum_getter;
		std::function<ProxySQL_Checksum_Value_2*(ProxySQL_Node_Entry*)> secondary_checksum_getter;
		bool has_checksum;
		bool has_secondary_checksum;
		const char* secondary_module_name;
	};

	// Initialize all supported modules with their configuration
	const ModuleConfig modules[] = {
		// Basic 3-param modules (no checksum)
		{"mysql_query_rules", &ProxySQL_Cluster::cluster_mysql_query_rules_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.mysql_query_rules; }, nullptr, false, false, nullptr},
		{"mysql_users", &ProxySQL_Cluster::cluster_mysql_users_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.mysql_users; }, nullptr, false, false, nullptr},
		{"proxysql_servers", &ProxySQL_Cluster::cluster_proxysql_servers_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.proxysql_servers; }, nullptr, false, false, nullptr},
		{"pgsql_users", &ProxySQL_Cluster::cluster_pgsql_users_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.pgsql_users; }, nullptr, false, false, nullptr},
		{"pgsql_query_rules", &ProxySQL_Cluster::cluster_pgsql_query_rules_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.pgsql_query_rules; }, nullptr, false, false, nullptr},

		// Runtime 4-param modules (with checksum)
		{"runtime_mysql_servers", &ProxySQL_Cluster::cluster_mysql_servers_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.mysql_servers; }, nullptr, true, false, nullptr},
		{"runtime_pgsql_servers", &ProxySQL_Cluster::cluster_pgsql_servers_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.pgsql_servers; }, nullptr, true, false, nullptr},

		// V2 5-param modules (with dual checksums)
		{"mysql_servers_v2", &ProxySQL_Cluster::cluster_mysql_servers_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.mysql_servers_v2; },
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.mysql_servers; }, true, true, "runtime_mysql_servers"},
		{"pgsql_servers_v2", &ProxySQL_Cluster::cluster_pgsql_servers_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.pgsql_servers_v2; },
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.pgsql_servers; }, true, true, "runtime_pgsql_servers"},

		// Variables modules (already unified)
		{"mysql_variables", &ProxySQL_Cluster::cluster_mysql_variables_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.mysql_variables; }, nullptr, false, false, nullptr},
		{"admin_variables", &ProxySQL_Cluster::cluster_admin_variables_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.admin_variables; }, nullptr, false, false, nullptr},
		{"ldap_variables", &ProxySQL_Cluster::cluster_ldap_variables_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.ldap_variables; }, nullptr, false, false, nullptr},
		{"pgsql_variables", &ProxySQL_Cluster::cluster_pgsql_variables_diffs_before_sync,
		 [](ProxySQL_Node_Entry* node) { return &node->checksums_values.pgsql_variables; }, nullptr, false, false, nullptr}
	};

	// Find the matching module configuration
	const ModuleConfig* config = nullptr;
	for (const auto& module : modules) {
		if (strcmp(module_name, module.name) == 0) {
			config = &module;
			break;
		}
	}

	if (!config) {
		proxy_error("Invalid module name supplied to get_peer_to_sync_variables_module: %s\n", module_name);
		return;
	}

	unsigned long long version = 0;
	unsigned long long epoch = 0;
	unsigned long long max_epoch = 0;
	char *hostname = NULL;
	char* ip_addr = NULL;
	uint16_t p = 0;
	char *checksum = NULL;
	char *secondary_checksum = NULL;

	// Get diff threshold using member pointer with atomic load
	unsigned int diff_threshold = (unsigned int)(GloProxyCluster->*(config->diff_member)).load();

	for (std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator it = umap_proxy_nodes.begin(); it != umap_proxy_nodes.end();) {
		ProxySQL_Node_Entry * node = it->second;
		// Use function pointer to access the correct checksum field
		ProxySQL_Checksum_Value_2 * v = config->checksum_getter(node);

		if (v->version > 1) {
			if ( v->epoch > epoch ) {
				max_epoch = v->epoch;
				if (v->diff_check >= diff_threshold) {
					epoch = v->epoch;
					version = v->version;

					// Clean up existing allocations
					if (hostname) free(hostname);
					if (ip_addr) free(ip_addr);
					if (checksum) free(checksum);
					if (secondary_checksum) free(secondary_checksum);

					// Allocate new values
					hostname=strdup(node->get_hostname());
					const char* ip = node->get_ipaddress();
					if (ip)
						ip_addr = strdup(ip);
					p = node->get_port();

					if (config->has_checksum) {
						checksum = strdup(v->checksum);
					}

					if (config->has_secondary_checksum && config->secondary_checksum_getter) {
						ProxySQL_Checksum_Value_2 * secondary_v = config->secondary_checksum_getter(node);
						if (secondary_v) {
							secondary_checksum = strdup(secondary_v->checksum);
						}
					}
				}
			}
		}

		++it;
	}

	if (epoch) {
		if (max_epoch > epoch) {
			proxy_warning("Cluster: detected a peer with %s epoch %llu, but not enough diff_check. We won't sync from epoch %llu: temporarily skipping sync\n", config->name, max_epoch, epoch);

			// Clean up allocated memory
			if (hostname) { free(hostname); hostname = NULL; }
			if (ip_addr) { free(ip_addr); ip_addr = NULL; }
			if (checksum) { free(checksum); checksum = NULL; }
			if (secondary_checksum) { free(secondary_checksum); secondary_checksum = NULL; }
		}
	}

	if (hostname) {
		*host = hostname;
		*port = p;
		if (ip_address) {
			*ip_address = ip_addr;
		}
		if (peer_checksum) {
			*peer_checksum = checksum;
		} else if (checksum) {
			free(checksum);  // Free if not requested
		}
		if (peer_secondary_checksum) {
			*peer_secondary_checksum = secondary_checksum;
		} else if (secondary_checksum) {
			free(secondary_checksum);  // Free if not requested
		}

		const char* log_name = config->secondary_module_name ? config->secondary_module_name : config->name;
		if (config->has_secondary_checksum && secondary_checksum) {
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with %s version %llu, epoch %llu, primary checksum %s, secondary checksum %s\n", hostname, p, config->name, version, epoch, checksum, secondary_checksum);
			proxy_info("Cluster: detected peer %s:%d with %s version %llu, epoch %llu\n", hostname, p, config->name, version, epoch);
		} else if (config->has_checksum) {
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with %s version %llu, epoch %llu, checksum %s\n", hostname, p, log_name, version, epoch, checksum);
			proxy_info("Cluster: detected peer %s:%d with %s version %llu, epoch %llu\n", hostname, p, log_name, version, epoch);
		} else {
			proxy_debug(PROXY_DEBUG_CLUSTER, 5, "Detected peer %s:%d with %s version %llu, epoch %llu\n", hostname, p, log_name, version, epoch);
			proxy_info("Cluster: detected peer %s:%d with %s version %llu, epoch %llu\n", hostname, p, log_name, version, epoch);
		}
	}
}

void ProxySQL_Cluster_Nodes::get_peer_to_sync_mysql_variables(char **host, uint16_t *port, char** ip_address) {
	get_peer_to_sync_variables_module("mysql_variables", host, port, ip_address, nullptr, nullptr);
}

void ProxySQL_Cluster_Nodes::get_peer_to_sync_admin_variables(char **host, uint16_t *port, char** ip_address) {
	get_peer_to_sync_variables_module("admin_variables", host, port, ip_address, nullptr, nullptr);
}

void ProxySQL_Cluster_Nodes::get_peer_to_sync_ldap_variables(char **host, uint16_t *port, char** ip_address) {
	get_peer_to_sync_variables_module("ldap_variables", host, port, ip_address, nullptr, nullptr);
}

void ProxySQL_Cluster_Nodes::get_peer_to_sync_pgsql_variables(char **host, uint16_t *port, char** ip_address) {
	get_peer_to_sync_variables_module("pgsql_variables", host, port, ip_address, nullptr, nullptr);
}

void ProxySQL_Cluster_Nodes::get_peer_to_sync_proxysql_servers(char **host, uint16_t *port, char** ip_address) {
	get_peer_to_sync_variables_module("proxysql_servers", host, port, ip_address, nullptr, nullptr);
}



/**
 * @brief Identifies the optimal cluster peer for PostgreSQL users synchronization.
 *
 * This function scans all available cluster nodes to find the best peer for synchronizing
 * PostgreSQL users configuration. It selects a peer based on the following criteria:
 * 1. The peer must have a valid pgsql_users checksum (version > 1)
 * 2. The peer should have the latest epoch timestamp
 * 3. The peer's diff_check count must exceed cluster_pgsql_users_diffs_before_sync threshold
 *
 * The algorithm prioritizes nodes with the most recent configuration changes while ensuring
 * sufficient differences have accumulated to justify synchronization. This prevents excessive
 * network traffic and unnecessary synchronization operations.
 *
 * @param host Pointer to store the hostname of the selected peer (caller must free)
 * @param port Pointer to store the port number of the selected peer
 * @param ip_address Pointer to store the IP address of the selected peer (caller must free)
 *
 * @note If no suitable peer is found, *host will be set to NULL
 * @note If a peer has the maximum epoch but insufficient diff_check, a warning is logged and sync is skipped
 * @note The function performs memory allocation for hostname and ip_address that must be freed by the caller
 * @note This is a PostgreSQL counterpart to get_peer_to_sync_mysql_users()
 * @see cluster_pgsql_users_diffs_before_sync
 * @see ProxySQL_Checksum_Value_2::pgsql_users
 */
void ProxySQL_Cluster_Nodes::get_peer_to_sync_pgsql_users(char **host, uint16_t *port, char** ip_address) {
	get_peer_to_sync_variables_module("pgsql_users", host, port, ip_address, nullptr, nullptr);
}

/**
 * @brief Identifies the optimal cluster peer for PostgreSQL query rules synchronization.
 *
 * This function scans all available cluster nodes to find the best peer for synchronizing
 * PostgreSQL query rules configuration. It selects a peer based on the following criteria:
 * 1. The peer must have a valid pgsql_query_rules checksum (version > 1)
 * 2. The peer should have the latest epoch timestamp
 * 3. The peer's diff_check count must exceed cluster_pgsql_query_rules_diffs_before_sync threshold
 *
 * The algorithm prioritizes nodes with the most recent query rules changes while ensuring
 * sufficient differences have accumulated to justify synchronization. This prevents excessive
 * network traffic and unnecessary synchronization operations for query rules that haven't
 * changed significantly.
 *
 * @param host Pointer to store the hostname of the selected peer (caller must free)
 * @param port Pointer to store the port number of the selected peer
 * @param ip_address Pointer to store the IP address of the selected peer (caller must free)
 *
 * @note If no suitable peer is found, *host will be set to NULL
 * @note If a peer has the maximum epoch but insufficient diff_check, a warning is logged and sync is skipped
 * @note The function performs memory allocation for hostname and ip_address that must be freed by the caller
 * @note This is a PostgreSQL counterpart to get_peer_to_sync_mysql_query_rules()
 * @see cluster_pgsql_query_rules_diffs_before_sync
 * @see ProxySQL_Checksum_Value_2::pgsql_query_rules
 */
void ProxySQL_Cluster_Nodes::get_peer_to_sync_pgsql_query_rules(char **host, uint16_t *port, char** ip_address) {
	get_peer_to_sync_variables_module("pgsql_query_rules", host, port, ip_address, nullptr, nullptr);
}

/**
 * @brief Identifies the optimal cluster peer for runtime PostgreSQL servers synchronization.
 *
 * This function scans all available cluster nodes to find the best peer for synchronizing
 * runtime PostgreSQL servers status and metrics. It selects a peer based on the following criteria:
 * 1. The peer must have a valid pgsql_servers runtime checksum (version > 1)
 * 2. The peer should have the latest epoch timestamp
 * 3. The peer's diff_check count must exceed cluster_pgsql_servers_diffs_before_sync threshold
 *
 * The function focuses on runtime data synchronization, which includes server status,
 * health metrics, connection counts, and other operational statistics. This enables
 * cluster nodes to maintain consistent views of PostgreSQL server operational states.
 *
 * @param host Pointer to store the hostname of the selected peer (caller must free)
 * @param port Pointer to store the port number of the selected peer
 * @param peer_checksum Pointer to store the runtime checksum string of the selected peer (caller must free, optional)
 * @param ip_address Pointer to store the IP address of the selected peer (caller must free)
 *
 * @note If no suitable peer is found, *host will be set to NULL
 * @note If a peer has the maximum epoch but insufficient diff_check, a warning is logged and sync is skipped
 * @note The function performs memory allocation for hostname, ip_address, and checksum that must be freed by the caller
 * @note This is a PostgreSQL counterpart to get_peer_to_sync_runtime_mysql_servers()
 * @see cluster_pgsql_servers_diffs_before_sync
 * @see ProxySQL_Checksum_Value_2::pgsql_servers
 */
void ProxySQL_Cluster_Nodes::get_peer_to_sync_runtime_pgsql_servers(char **host, uint16_t *port, char **peer_checksum, char** ip_address) {
	get_peer_to_sync_variables_module("runtime_pgsql_servers", host, port, ip_address, peer_checksum, nullptr);
}

/**
 * @brief Identifies the optimal cluster peer for PostgreSQL servers v2 synchronization.
 *
 * This function scans all available cluster nodes to find the best peer for synchronizing
 * PostgreSQL servers configuration. It selects a peer based on the following criteria:
 * 1. The peer must have a valid pgsql_servers_v2 checksum (version > 1)
 * 2. The peer should have the latest epoch timestamp
 * 3. The peer's diff_check count must exceed cluster_pgsql_servers_diffs_before_sync threshold
 *
 * In addition to connection information, this function also provides checksums for both
 * the static configuration (pgsql_servers_v2) and runtime status (pgsql_servers) if requested.
 * This enables the caller to perform comprehensive synchronization of both configuration
 * and runtime data.
 *
 * @param host Pointer to store the hostname of the selected peer (caller must free)
 * @param port Pointer to store the port number of the selected peer
 * @param peer_pgsql_servers_v2_checksum Pointer to store the pgsql_servers_v2 checksum string (caller must free, optional)
 * @param peer_runtime_pgsql_servers_checksum Pointer to store the runtime pgsql_servers checksum string (caller must free, optional)
 * @param ip_address Pointer to store the IP address of the selected peer (caller must free)
 *
 * @note If no suitable peer is found, *host will be set to NULL
 * @note If a peer has the maximum epoch but insufficient diff_check, a warning is logged and sync is skipped
 * @note The function performs memory allocation for all returned strings that must be freed by the caller
 * @note Runtime checksum is only provided if the peer has valid runtime data (version > 1)
 * @note This is a PostgreSQL counterpart to get_peer_to_sync_mysql_servers_v2()
 * @see cluster_pgsql_servers_diffs_before_sync
 * @see ProxySQL_Checksum_Value_2::pgsql_servers_v2
 * @see ProxySQL_Checksum_Value_2::pgsql_servers
 */
void ProxySQL_Cluster_Nodes::get_peer_to_sync_pgsql_servers_v2(char** host, uint16_t* port, char** peer_pgsql_servers_v2_checksum,
	char** peer_runtime_pgsql_servers_checksum, char** ip_address) {
	get_peer_to_sync_variables_module("pgsql_servers_v2", host, port, ip_address, peer_pgsql_servers_v2_checksum, peer_runtime_pgsql_servers_checksum);
}


SQLite3_result * ProxySQL_Cluster_Nodes::stats_proxysql_servers_checksums() {
	const int colnum=9;
	SQLite3_result *result=new SQLite3_result(colnum);
	result->add_column_definition(SQLITE_TEXT,"hostname");
	result->add_column_definition(SQLITE_TEXT,"port");
	result->add_column_definition(SQLITE_TEXT,"name");
	result->add_column_definition(SQLITE_TEXT,"version");
	result->add_column_definition(SQLITE_TEXT,"epoch");
	result->add_column_definition(SQLITE_TEXT,"checksum");
	result->add_column_definition(SQLITE_TEXT,"last_changed");
	result->add_column_definition(SQLITE_TEXT,"last_updated");
	result->add_column_definition(SQLITE_TEXT,"diff_check");

	char buf[32];
	int k;
	pthread_mutex_lock(&mutex);
	//unsigned long long curtime = monotonic_time();
	for( std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator it = umap_proxy_nodes.begin(); it != umap_proxy_nodes.end(); ) {
		ProxySQL_Node_Entry * node = it->second;
		ProxySQL_Checksum_Value_2 * vals[7];
		vals[0] = &node->checksums_values.admin_variables;
		vals[1] = &node->checksums_values.mysql_query_rules;
		vals[2] = &node->checksums_values.mysql_servers;
		vals[3] = &node->checksums_values.mysql_users;
		vals[4] = &node->checksums_values.mysql_variables;
		vals[5] = &node->checksums_values.proxysql_servers;
		vals[6] = &node->checksums_values.mysql_servers_v2;
		for (int i=0; i<7 ; i++) {
			ProxySQL_Checksum_Value_2 *v = vals[i];
			char **pta=(char **)malloc(sizeof(char *)*colnum);
			pta[0]=strdup(node->get_hostname());
			snprintf(buf, sizeof(buf), "%d", node->get_port());
			pta[1]=strdup(buf);

			switch (i) {
				case 0:
					pta[2]=strdup((char *)"admin_variables");
					break;
				case 1:
					pta[2]=strdup((char *)"mysql_query_rules");
					break;
				case 2:
					pta[2]=strdup((char *)"mysql_servers");
					break;
				case 3:
					pta[2]=strdup((char *)"mysql_users");
					break;
				case 4:
					pta[2]=strdup((char *)"mysql_variables");
					break;
				case 5:
					pta[2]=strdup((char *)"proxysql_servers");
					break;
				case 6:
					pta[2]=strdup((char*)"mysql_servers_v2");
					break;
				default:
					break;
			}
			snprintf(buf, sizeof(buf), "%llu", v->version);
			pta[3]=strdup(buf);
			snprintf(buf, sizeof(buf), "%llu", v->epoch);
			pta[4]=strdup(buf);
			pta[5]=strdup(v->checksum);
			snprintf(buf, sizeof(buf), "%ld", v->last_changed);
			pta[6]=strdup(buf);
			snprintf(buf, sizeof(buf), "%ld", v->last_updated);
			pta[7]=strdup(buf);
			snprintf(buf, sizeof(buf), "%u", v->diff_check);
			pta[8]=strdup(buf);


			result->add_row(pta);
			for (k=0; k<colnum; k++) {
				if (pta[k])
					free(pta[k]);
				}
			free(pta);
		}
		it++;
	}
	pthread_mutex_unlock(&mutex);
	return result;
}

SQLite3_result * ProxySQL_Cluster_Nodes::stats_proxysql_servers_metrics() {
	const int colnum=10;
	SQLite3_result *result=new SQLite3_result(colnum);
	result->add_column_definition(SQLITE_TEXT,"hostname");
	result->add_column_definition(SQLITE_TEXT,"port");
	result->add_column_definition(SQLITE_TEXT,"weight");
	result->add_column_definition(SQLITE_TEXT,"comment");
	result->add_column_definition(SQLITE_TEXT,"response_time_ms");
	result->add_column_definition(SQLITE_TEXT,"uptime_s");
	result->add_column_definition(SQLITE_TEXT,"last_check_ms");
	result->add_column_definition(SQLITE_TEXT,"Queries");
	result->add_column_definition(SQLITE_TEXT,"Client_Connections_connected");
	result->add_column_definition(SQLITE_TEXT,"Client_Connections_created");

	char buf[32];
	int k;
	pthread_mutex_lock(&mutex);
	unsigned long long curtime = monotonic_time();
	for( std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator it = umap_proxy_nodes.begin(); it != umap_proxy_nodes.end(); ) {
		ProxySQL_Node_Entry * node = it->second;
		char **pta=(char **)malloc(sizeof(char *)*colnum);
		pta[0]=strdup(node->get_hostname());
		snprintf(buf, sizeof(buf), "%d", node->get_port());
		pta[1]=strdup(buf);
		snprintf(buf, sizeof(buf), "%lu", node->get_weight());
		pta[2]=strdup(buf);
		pta[3]=strdup(node->get_comment());
		ProxySQL_Node_Metrics *curr = node->get_metrics_curr();
		// ProxySQL_Node_Metrics *prev = node->get_metrics_prev();
		snprintf(buf, sizeof(buf), "%llu", curr->response_time_us/1000);
		pta[4]=strdup(buf);
		snprintf(buf, sizeof(buf), "%llu", curr->ProxySQL_Uptime);
		pta[5]=strdup(buf);
		snprintf(buf, sizeof(buf), "%llu", (curtime - curr->read_time_us)/1000);
		pta[6]=strdup(buf);
		snprintf(buf, sizeof(buf), "%llu", curr->Questions);
		pta[7]=strdup(buf);
		snprintf(buf, sizeof(buf), "%llu", curr->Client_Connections_connected);
		pta[8]=strdup(buf);
		snprintf(buf, sizeof(buf), "%llu", curr->Client_Connections_created);
		pta[9]=strdup(buf);

		result->add_row(pta);
		for (k=0; k<colnum; k++) {
		if (pta[k])
			free(pta[k]);
		}
		free(pta);
		it++;
	}
	pthread_mutex_unlock(&mutex);
	return result;
}

#ifdef PROXYSQL40
SQLite3_result * ProxySQL_Cluster_Nodes::stats_proxysql_servers_status(const std::string& leader_uuid) {
	const int colnum=10;
	SQLite3_result *result=new SQLite3_result(colnum);
	result->add_column_definition(SQLITE_TEXT,"hostname");
	result->add_column_definition(SQLITE_TEXT,"port");
	result->add_column_definition(SQLITE_TEXT,"weight");
	result->add_column_definition(SQLITE_TEXT,"master");
	result->add_column_definition(SQLITE_TEXT,"global_version");
	result->add_column_definition(SQLITE_TEXT,"check_age_us");
	result->add_column_definition(SQLITE_TEXT,"ping_time_us");
	result->add_column_definition(SQLITE_TEXT,"checks_OK");
	result->add_column_definition(SQLITE_TEXT,"checks_ERR");
	result->add_column_definition(SQLITE_TEXT,"uuid");

	char buf[64];
	int k;
	pthread_mutex_lock(&mutex);
	unsigned long long now = monotonic_time();
	for( std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator it = umap_proxy_nodes.begin(); it != umap_proxy_nodes.end(); ) {
		ProxySQL_Node_Entry * node = it->second;
		char **pta=(char **)malloc(sizeof(char *)*colnum);
		pta[0]=strdup(node->get_hostname());
		snprintf(buf, sizeof(buf), "%d", node->get_port());
		pta[1]=strdup(buf);
		snprintf(buf, sizeof(buf), "%lu", node->get_weight());
		pta[2]=strdup(buf);
		const char *nuuid = node->get_uuid();
		bool is_master = (nuuid != NULL && leader_uuid.empty() == false && leader_uuid == nuuid);
		pta[3]=strdup(is_master ? "YES" : "NO");
		snprintf(buf, sizeof(buf), "%lu", (unsigned long)node->get_global_version());
		pta[4]=strdup(buf);
		unsigned long long last = node->get_last_success_at_us();
		if (last == 0) {
			pta[5]=strdup("-1");
		} else {
			snprintf(buf, sizeof(buf), "%llu", now - last);
			pta[5]=strdup(buf);
		}
		ProxySQL_Node_Metrics *curr = node->get_metrics_curr();
		snprintf(buf, sizeof(buf), "%llu", curr->response_time_us);
		pta[6]=strdup(buf);
		snprintf(buf, sizeof(buf), "%lu", (unsigned long)node->get_checks_ok());
		pta[7]=strdup(buf);
		snprintf(buf, sizeof(buf), "%lu", (unsigned long)node->get_checks_err());
		pta[8]=strdup(buf);
		pta[9]=strdup(nuuid ? nuuid : "");

		result->add_row(pta);
		for (k=0; k<colnum; k++) {
			if (pta[k])
				free(pta[k]);
		}
		free(pta);
		it++;
	}
	pthread_mutex_unlock(&mutex);
	return result;
}

SQLite3_result * ProxySQL_Cluster::get_stats_proxysql_servers_status() {
	std::string l_host; int l_port = 0; std::string l_uuid;
	get_leader_info(l_host, l_port, l_uuid);
	return nodes.stats_proxysql_servers_status(l_uuid);
}

std::vector<Cluster_Leader_Candidate> ProxySQL_Cluster_Nodes::get_leader_candidates(unsigned long long alive_timeout_us) {
	std::vector<Cluster_Leader_Candidate> candidates;
	unsigned long long now = monotonic_time();
	pthread_mutex_lock(&mutex);
	for (auto it = umap_proxy_nodes.begin(); it != umap_proxy_nodes.end(); it++) {
		ProxySQL_Node_Entry * node = it->second;
		Cluster_Leader_Candidate c;
		c.uuid = (node->get_uuid() ? node->get_uuid() : "");
		c.hostname = node->get_hostname();
		c.port = node->get_port();
		c.weight = node->get_weight();
		bool is_self = (GloVars.uuid && node->get_uuid() && strcmp(node->get_uuid(), GloVars.uuid) == 0);
		unsigned long long last = node->get_last_success_at_us();
		c.alive = is_self || (last != 0 && (now - last) < alive_timeout_us);
		candidates.push_back(c);
	}
	pthread_mutex_unlock(&mutex);
	return candidates;
}

#endif /* PROXYSQL40 */
SQLite3_result * ProxySQL_Cluster_Nodes::dump_table_proxysql_servers() {
	const int colnum=4;
	SQLite3_result *result=new SQLite3_result(colnum);
	result->add_column_definition(SQLITE_TEXT,"hostname");
	result->add_column_definition(SQLITE_TEXT,"port");
	result->add_column_definition(SQLITE_TEXT,"weight");
	result->add_column_definition(SQLITE_TEXT,"comment");
	char buf[32];
	int k;
	pthread_mutex_lock(&mutex);
	for( std::unordered_map<uint64_t, ProxySQL_Node_Entry *>::iterator it = umap_proxy_nodes.begin(); it != umap_proxy_nodes.end(); ) {
		ProxySQL_Node_Entry * node = it->second;
		char **pta=(char **)malloc(sizeof(char *)*colnum);
		pta[0]=strdup(node->get_hostname());
		snprintf(buf, sizeof(buf), "%d", node->get_port());
		pta[1]=strdup(buf);
		snprintf(buf, sizeof(buf), "%lu", node->get_weight());
		pta[2]=strdup(buf);
		pta[3]=strdup(node->get_comment());
		result->add_row(pta);
		for (k=0; k<colnum; k++) {
		if (pta[k])
			free(pta[k]);
		}
		free(pta);
		it++;
	}
	pthread_mutex_unlock(&mutex);
	return result;
}

vector<pair<string, ProxySQL_Checksum_Value_2*>> get_module_checksums(ProxySQL_Node_Entry* entry) {
	if (entry == nullptr) { return {}; }

	vector<pair<string, ProxySQL_Checksum_Value_2*>> res {};
	res.push_back({"admin_variables", &entry->checksums_values.admin_variables});
	res.push_back({"mysql_query_rules", &entry->checksums_values.mysql_query_rules});
	res.push_back({"mysql_servers", &entry->checksums_values.mysql_servers});
	res.push_back({"mysql_users", &entry->checksums_values.mysql_users});
	res.push_back({"mysql_variables", &entry->checksums_values.mysql_variables});
	res.push_back({"proxysql_servers", &entry->checksums_values.proxysql_servers});
	res.push_back({"mysql_servers_v2", &entry->checksums_values.mysql_servers_v2});

	return res;
}

#ifdef PROXYSQL40
void ProxySQL_Cluster_Nodes::update_prometheus_nodes_metrics(unsigned long long alive_timeout_us) {
#else
void ProxySQL_Cluster_Nodes::update_prometheus_nodes_metrics() {
#endif /* PROXYSQL40 */
	using dyn_gauge = p_cluster_nodes_dyn_gauge;
	using dyn_counter = p_cluster_nodes_dyn_counter;

	// Lock order: a Cluster peer thread holds 'mutex' across
	// ProxySQL_Node_Entry::set_checksums(), and the query rules pulls (and, on
	// v4.0, the servers pulls) started from there take 'sql_query_global_mutex'.
	// So a thread that holds the global SQL mutex must never wait for 'mutex':
	// that is the case of SHOW PROMETHEUS METRICS, which collects the metrics
	// from within an Admin statement. Such a caller only tries the lock and, if a peer thread
	// holds it, skips this refresh; the node gauges keep their previous values
	// until the next scrape. Callers that do not hold the global SQL mutex
	// (REST /metrics, the TSDB sampler) still wait for it as before.
	if (proxysql_admin_global_sql_lock_depth() > 0) {
		if (pthread_mutex_trylock(&mutex) != 0) {
			return;
		}
	} else {
		pthread_mutex_lock(&mutex);
	}

	vector<string> cur_node_metrics {};
	vector<string> cur_node_checksums {};

	// Update metrics for both 'servers_checksums' and 'servers_metrics'
	for (const auto& node_entry : umap_proxy_nodes) {
		const string hostname { node_entry.second->get_hostname() };
		const string port { std::to_string(node_entry.second->get_port()) };
		const vector<pair<string,ProxySQL_Checksum_Value_2*>> modules_name_checksum { get_module_checksums(node_entry.second) };

		const string m_node_metrics_id { hostname + ":" + port };
		const std::map<string, string> m_common_labels { { "hostname", hostname }, { "port", port } };

		// Update the current nodes metric list
		cur_node_metrics.push_back(m_node_metrics_id);

		for (const std::pair<string,ProxySQL_Checksum_Value_2*>& module_name_checksum : modules_name_checksum) {
			const string module_name { module_name_checksum.first };
			const ProxySQL_Checksum_Value_2* module_checksum { module_name_checksum.second };

			std::map<string, string> m_module_labels { m_common_labels.begin(), m_common_labels.end() };
			m_module_labels.insert({ "name", module_name });

			// Update the current nodes checksum list
			const string m_node_checksum_id { hostname + ":" + port + ":" + module_name_checksum.first };
			cur_node_checksums.push_back(m_node_checksum_id);

			// proxysql_servers_checksum
			p_update_map_counter(
				this->metrics.p_proxysql_servers_checksum_version,
				this->metrics.p_dyn_counter_array[p_cluster_nodes_dyn_counter::proxysql_servers_checksums_version_total],
				m_node_checksum_id, m_module_labels, module_name_checksum.second->version
			);

			vector<tuple<map<string,prometheus::Gauge*>&,p_cluster_nodes_dyn_gauge::metric,double>> checksum_gauges {
				std::make_tuple(std::ref(this->metrics.p_proxysql_servers_checksums_epoch), dyn_gauge::proxysql_servers_checksums_epoch, module_checksum->epoch),
				std::make_tuple(std::ref(this->metrics.p_proxysql_servers_checksums_updated_at), dyn_gauge::proxysql_servers_checksums_updated_at, module_checksum->last_updated),
				std::make_tuple(std::ref(this->metrics.p_proxysql_servers_checksums_changed_at), dyn_gauge::proxysql_servers_checksums_changed_at, module_checksum->last_changed),
				std::make_tuple(std::ref(this->metrics.p_proxysql_servers_checksums_diff_check), dyn_gauge::proxysql_servers_checksums_diff_check, module_checksum->diff_check)
			};

			for (const auto& checksum_gauge : checksum_gauges) {
				p_update_map_gauge(
					std::get<0>(checksum_gauge), this->metrics.p_dyn_gauge_array[std::get<1>(checksum_gauge)],
					m_node_checksum_id, m_module_labels, std::get<2>(checksum_gauge)
				);
			}
		}

		const ProxySQL_Node_Metrics* node_metrics = node_entry.second->get_metrics_curr();
		const double conns_created = node_metrics->Client_Connections_created;

		vector<tuple<map<string,prometheus::Counter*>&, p_cluster_nodes_dyn_counter::metric, double>> metric_counters {
			std::make_tuple(std::ref(this->metrics.p_proxysql_servers_metrics_queries), dyn_counter::proxysql_servers_metrics_queries, node_metrics->Questions),
			std::make_tuple(std::ref(this->metrics.p_proxysql_servers_metrics_client_conns_created), dyn_counter::proxysql_servers_metrics_client_conns_created, conns_created),
			std::make_tuple(std::ref(this->metrics.p_proxysql_servers_metrics_uptime_s), dyn_counter::proxysql_servers_metrics_uptime_s, node_metrics->ProxySQL_Uptime)
		};

		const uint64_t curtime = monotonic_time();
		const uint64_t read_time_us = node_entry.second->get_metrics_curr()->read_time_us;
		const double last_check_ms = (curtime - read_time_us) / 1000.0;
		const double response_time_ms = node_metrics->response_time_us / 1000.0;
		const double conns_connected = node_metrics->Client_Connections_connected;
#ifdef PROXYSQL40
		const unsigned long long last_ok = node_entry.second->get_last_success_at_us();
		const double node_alive = (last_ok != 0 && (curtime - last_ok) < alive_timeout_us) ? 1.0 : 0.0;
#endif /* PROXYSQL40 */

		vector<tuple<map<string,prometheus::Gauge*>&, dyn_gauge::metric, double>> metric_gauges {
			std::make_tuple(std::ref(this->metrics.p_proxysql_servers_metrics_last_check_ms), dyn_gauge::proxysql_servers_metrics_last_check_ms, last_check_ms),
			std::make_tuple(std::ref(this->metrics.p_proxysql_servers_metrics_response_time_ms), dyn_gauge::proxysql_servers_metrics_response_time_ms, response_time_ms),
			std::make_tuple(std::ref(this->metrics.p_proxysql_servers_metrics_client_conns_connected), dyn_gauge::proxysql_servers_metrics_client_conns_connected, conns_connected),
#ifdef PROXYSQL40
			std::make_tuple(std::ref(this->metrics.p_proxysql_servers_alive), dyn_gauge::proxysql_servers_alive, node_alive),
#endif /* PROXYSQL40 */
		};

		for (const auto& metric_gauge : metric_gauges) {
			p_update_map_gauge(
				std::get<0>(metric_gauge), this->metrics.p_dyn_gauge_array[std::get<1>(metric_gauge)],
				m_node_metrics_id, m_common_labels, std::get<2>(metric_gauge)
			);
		}

		for (const auto& metric_counter : metric_counters) {
			p_update_map_counter(
				std::get<0>(metric_counter), this->metrics.p_dyn_counter_array[std::get<1>(metric_counter)],
				m_node_metrics_id, m_common_labels, std::get<2>(metric_counter)
			);
		}
	}

	// Remove no longer present nodes
	vector<string> missing_server_metrics_keys {};
	vector<string> missing_server_checksums_keys {};

	for (const auto& key : metrics.p_proxysql_servers_metrics_uptime_s) {
		if (std::find(cur_node_metrics.begin(), cur_node_metrics.end(), key.first) == cur_node_metrics.end()) {
			missing_server_metrics_keys.push_back(key.first);
		}
	}
	for (const auto& key : metrics.p_proxysql_servers_checksum_version) {
		if (std::find(cur_node_checksums.begin(), cur_node_checksums.end(), key.first) == cur_node_checksums.end()) {
			missing_server_checksums_keys.push_back(key.first);
		}
	}

	vector<pair<map<string, prometheus::Counter*>&, p_cluster_nodes_dyn_counter::metric>> counter_maps {
		{ metrics.p_proxysql_servers_metrics_uptime_s, dyn_counter::proxysql_servers_metrics_uptime_s },
		{ metrics.p_proxysql_servers_metrics_queries, dyn_counter::proxysql_servers_metrics_queries },
		{ metrics.p_proxysql_servers_metrics_client_conns_created, dyn_counter::proxysql_servers_metrics_client_conns_created },

		{ metrics.p_proxysql_servers_checksum_version, dyn_counter::proxysql_servers_checksums_version_total },
	};
	vector<pair<map<string, prometheus::Gauge*>&, p_cluster_nodes_dyn_gauge::metric>> gauge_maps {
		{ metrics.p_proxysql_servers_metrics_weight, dyn_gauge::proxysql_servers_metrics_weight },
		{ metrics.p_proxysql_servers_metrics_response_time_ms, dyn_gauge::proxysql_servers_metrics_response_time_ms },
		{ metrics.p_proxysql_servers_metrics_last_check_ms, dyn_gauge::proxysql_servers_metrics_last_check_ms },
		{ metrics.p_proxysql_servers_metrics_client_conns_connected, dyn_gauge::proxysql_servers_metrics_client_conns_connected },
#ifdef PROXYSQL40
		{ metrics.p_proxysql_servers_alive, dyn_gauge::proxysql_servers_alive },
#endif /* PROXYSQL40 */

		{ metrics.p_proxysql_servers_checksums_epoch, dyn_gauge::proxysql_servers_checksums_epoch },
		{ metrics.p_proxysql_servers_checksums_updated_at, dyn_gauge::proxysql_servers_checksums_updated_at },
		{ metrics.p_proxysql_servers_checksums_changed_at, dyn_gauge::proxysql_servers_checksums_changed_at },
		{ metrics.p_proxysql_servers_checksums_diff_check, dyn_gauge::proxysql_servers_checksums_diff_check },
	};

	const auto delete_metric_counter =
		[this](const string& key, map<string, prometheus::Counter*>& m_map, dyn_counter::metric m_val) {
			auto counter = m_map.find(key);
			if (counter != m_map.end()) {
				metrics.p_dyn_counter_array[m_val]->Remove(counter->second);
				m_map.erase(counter);
			}
		};
	const auto delete_metric_gauge =
		[this](const string& key, map<string, prometheus::Gauge*>& m_map, dyn_gauge::metric m_val) {
			auto counter = m_map.find(key);
			if (counter != m_map.end()) {
				metrics.p_dyn_gauge_array[m_val]->Remove(counter->second);
				m_map.erase(counter);
			}
		};

	for (const auto& key : missing_server_metrics_keys) {
		for (const auto& counter_map : counter_maps) {
			delete_metric_counter(key, counter_map.first, counter_map.second);
		}
		for (const auto& gauge_map : gauge_maps) {
			delete_metric_gauge(key, gauge_map.first, gauge_map.second);
		}
	}

	for (const auto& key : missing_server_checksums_keys) {
		for (const auto& counter_map : counter_maps) {
			delete_metric_counter(key, counter_map.first, counter_map.second);
		}
		for (const auto& gauge_map : gauge_maps) {
			delete_metric_gauge(key, gauge_map.first, gauge_map.second);
		}
	}

	pthread_mutex_unlock(&mutex);
}

using cluster_counter_tuple =
	std::tuple<
		p_cluster_counter::metric,
		metric_name,
		metric_help,
		metric_tags
	>;

using cluster_gauge_tuple =
	std::tuple<
		p_cluster_gauge::metric,
		metric_name,
		metric_help,
		metric_tags
	>;

using cluster_counter_vector = std::vector<cluster_counter_tuple>;
using cluster_gauge_vector = std::vector<cluster_gauge_tuple>;

/**
 * @brief Metrics map holding the metrics for the 'ProxySQL_Cluster' module.
 *
 * @note Many metrics in this map, share a common "id name", because
 *  they differ only by label, because of this, HELP is shared between
 *  them. For better visual identification of this groups they are
 *  sepparated using a line separator comment.
 */
const std::tuple<cluster_counter_vector, cluster_gauge_vector>
cluster_metrics_map = std::make_tuple(
	cluster_counter_vector {
		// mysql_query_rules

		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_mysql_query_rules_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_query_rules" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_query_rules_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_query_rules" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// mysql_servers_*

		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_replication_hostgroups_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_replication_hostgroups" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_replication_hostgroups_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_replication_hostgroups" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_group_replication_hostgroups_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_group_replication_hostgroups" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_group_replication_hostgroups_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_group_replication_hostgroups" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_galera_hostgroups_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_galera_hostgroups" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_galera_hostgroups_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_galera_hostgroups" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_aws_aurora_hostgroups_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_aws_aurora_hostgroups" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_aws_aurora_hostgroups_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_aws_aurora_hostgroups" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_hostgroup_attributes_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_hostgroup_attributes" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_hostgroup_attributes_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_hostgroup_attributes" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_ssl_params_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_ssl_params" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_ssl_params_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_ssl_params" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_aws_rds_bgd_hostgroups_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_aws_rds_bgd_hostgroups" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_aws_rds_bgd_hostgroups_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_aws_rds_bgd_hostgroups" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_runtime_checks_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_runtime_checks" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_servers_runtime_checks_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_servers_runtime_checks" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// mysql_users_*

		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_mysql_users_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_users" },
				{ "status", "success" }
			}

		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_users_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_users" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// proxysql_servers_*
		// ====================================================================
		std::make_tuple (
			p_cluster_counter::pulled_proxysql_servers_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "proxysql_servers" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_proxysql_servers_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "proxysql_servers" },
				{ "status", "failure" }
			}
		),
		// ====================================================================

		// mysql_variables_*
		std::make_tuple (
			p_cluster_counter::pulled_mysql_variables_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_variables" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_variables_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_variables" },
				{ "status", "failure" }
			}
		),

		// admin_variables_*
		std::make_tuple (
			p_cluster_counter::pulled_admin_variables_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "admin_variables" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_admin_variables_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "admin_variables" },
				{ "status", "failure" }
			}
		),

		// ldap_variables_*
		std::make_tuple (
			p_cluster_counter::pulled_ldap_variables_success,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "ldap_variables" },
				{ "status", "success" }
			}
		),
			std::make_tuple (
				p_cluster_counter::pulled_ldap_variables_failure,
				"proxysql_cluster_pulled_total",
				"Number of times a 'module' have been pulled from a peer.",
				metric_tags {
					{ "module_name", "ldap_variables" },
					{ "status", "failure" }
				}
			),

			// pgsql modules
			std::make_tuple (
				p_cluster_counter::pulled_pgsql_query_rules_success,
				"proxysql_cluster_pulled_total",
				"Number of times a 'module' have been pulled from a peer.",
				metric_tags {
					{ "module_name", "pgsql_query_rules" },
					{ "status", "success" }
				}
			),
			std::make_tuple (
				p_cluster_counter::pulled_pgsql_query_rules_failure,
				"proxysql_cluster_pulled_total",
				"Number of times a 'module' have been pulled from a peer.",
				metric_tags {
					{ "module_name", "pgsql_query_rules" },
					{ "status", "failure" }
				}
			),
			std::make_tuple (
				p_cluster_counter::pulled_pgsql_servers_success,
				"proxysql_cluster_pulled_total",
				"Number of times a 'module' have been pulled from a peer.",
				metric_tags {
					{ "module_name", "pgsql_servers" },
					{ "status", "success" }
				}
			),
			std::make_tuple (
				p_cluster_counter::pulled_pgsql_servers_failure,
				"proxysql_cluster_pulled_total",
				"Number of times a 'module' have been pulled from a peer.",
				metric_tags {
					{ "module_name", "pgsql_servers" },
					{ "status", "failure" }
				}
			),
			std::make_tuple (
				p_cluster_counter::pulled_pgsql_users_success,
				"proxysql_cluster_pulled_total",
				"Number of times a 'module' have been pulled from a peer.",
				metric_tags {
					{ "module_name", "pgsql_users" },
					{ "status", "success" }
				}
			),
			std::make_tuple (
				p_cluster_counter::pulled_pgsql_users_failure,
				"proxysql_cluster_pulled_total",
				"Number of times a 'module' have been pulled from a peer.",
				metric_tags {
					{ "module_name", "pgsql_users" },
					{ "status", "failure" }
				}
			),
			std::make_tuple (
				p_cluster_counter::pulled_pgsql_variables_success,
				"proxysql_cluster_pulled_total",
				"Number of times a 'module' have been pulled from a peer.",
				metric_tags {
					{ "module_name", "pgsql_variables" },
					{ "status", "success" }
				}
			),
			std::make_tuple (
				p_cluster_counter::pulled_pgsql_variables_failure,
				"proxysql_cluster_pulled_total",
				"Number of times a 'module' have been pulled from a peer.",
				metric_tags {
					{ "module_name", "pgsql_variables" },
					{ "status", "failure" }
				}
			),

			// mysql_ldap_mappings_*
			std::make_tuple (
				p_cluster_counter::pulled_mysql_ldap_mapping_success,
				"proxysql_cluster_pulled_total",
				"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_ldap_mapping" },
				{ "status", "success" }
			}
		),
		std::make_tuple (
			p_cluster_counter::pulled_mysql_ldap_mapping_failure,
			"proxysql_cluster_pulled_total",
			"Number of times a 'module' have been pulled from a peer.",
			metric_tags {
				{ "module_name", "mysql_ldap_mapping" },
				{ "status", "failure" }
			}
		),

		// sync_conflict same epoch
		// ====================================================================
		std::make_tuple (
			p_cluster_counter::sync_conflict_mysql_query_rules_share_epoch,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "mysql_query_rules" },
				{ "reason", "servers_share_epoch" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_conflict_mysql_servers_share_epoch,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "mysql_servers" },
				{ "reason", "servers_share_epoch" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_conflict_proxysql_servers_share_epoch,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "proxysql_servers" },
				{ "reason", "servers_share_epoch" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_conflict_mysql_users_share_epoch,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "mysql_users" },
				{ "reason", "servers_share_epoch" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_conflict_mysql_variables_share_epoch,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "mysql_variables" },
				{ "reason", "servers_share_epoch" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_conflict_admin_variables_share_epoch,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "admin_variables" },
				{ "reason", "servers_share_epoch" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_conflict_ldap_variables_share_epoch,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "ldap_variables" },
				{ "reason", "servers_share_epoch" }
			}
		),
			std::make_tuple (
				p_cluster_counter::sync_conflict_pgsql_query_rules_share_epoch,
				"proxysql_cluster_syn_conflict_total",
				"Number of times a 'module' has not been able to be synced.",
				metric_tags {
					{ "module_name", "pgsql_query_rules" },
					{ "reason", "servers_share_epoch" }
				}
			),
			std::make_tuple (
				p_cluster_counter::sync_conflict_pgsql_servers_share_epoch,
				"proxysql_cluster_syn_conflict_total",
				"Number of times a 'module' has not been able to be synced.",
				metric_tags {
					{ "module_name", "pgsql_servers" },
					{ "reason", "servers_share_epoch" }
				}
			),
			std::make_tuple (
				p_cluster_counter::sync_conflict_pgsql_users_share_epoch,
				"proxysql_cluster_syn_conflict_total",
				"Number of times a 'module' has not been able to be synced.",
				metric_tags {
					{ "module_name", "pgsql_users" },
					{ "reason", "servers_share_epoch" }
				}
			),
			std::make_tuple (
				p_cluster_counter::sync_conflict_pgsql_variables_share_epoch,
				"proxysql_cluster_syn_conflict_total",
				"Number of times a 'module' has not been able to be synced.",
				metric_tags {
					{ "module_name", "pgsql_variables" },
				{ "reason", "servers_share_epoch" }
			}
		),
		// ====================================================================

		// sync_delayed due to version one
		// ====================================================================
		std::make_tuple (
			p_cluster_counter::sync_delayed_mysql_query_rules_version_one,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "mysql_query_rules" },
				{ "reason", "version_one" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_delayed_mysql_servers_version_one,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "mysql_servers" },
				{ "reason", "version_one" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_delayed_mysql_users_version_one,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "mysql_users" },
				{ "reason", "version_one" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_delayed_proxysql_servers_version_one,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "proxysql_servers" },
				{ "reason", "version_one" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_delayed_mysql_variables_version_one,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "mysql_variables" },
				{ "reason", "version_one" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_delayed_admin_variables_version_one,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "admin_variables" },
				{ "reason", "version_one" }
			}
		),
		std::make_tuple (
			p_cluster_counter::sync_delayed_ldap_variables_version_one,
			"proxysql_cluster_syn_conflict_total",
			"Number of times a 'module' has not been able to be synced.",
			metric_tags {
				{ "module_name", "ldap_variables" },
				{ "reason", "version_one" }
			}
		),
			std::make_tuple (
				p_cluster_counter::sync_delayed_pgsql_query_rules_version_one,
				"proxysql_cluster_syn_conflict_total",
				"Number of times a 'module' has not been able to be synced.",
				metric_tags {
					{ "module_name", "pgsql_query_rules" },
					{ "reason", "version_one" }
				}
			),
			std::make_tuple (
				p_cluster_counter::sync_delayed_pgsql_servers_version_one,
				"proxysql_cluster_syn_conflict_total",
				"Number of times a 'module' has not been able to be synced.",
				metric_tags {
					{ "module_name", "pgsql_servers" },
					{ "reason", "version_one" }
				}
			),
			std::make_tuple (
				p_cluster_counter::sync_delayed_pgsql_users_version_one,
				"proxysql_cluster_syn_conflict_total",
				"Number of times a 'module' has not been able to be synced.",
				metric_tags {
					{ "module_name", "pgsql_users" },
					{ "reason", "version_one" }
				}
			),
			std::make_tuple (
				p_cluster_counter::sync_delayed_pgsql_variables_version_one,
				"proxysql_cluster_syn_conflict_total",
				"Number of times a 'module' has not been able to be synced.",
				metric_tags {
					{ "module_name", "pgsql_variables" },
				{ "reason", "version_one" }
			}
		),
#ifdef PROXYSQL40
		std::make_tuple (
			p_cluster_counter::cluster_leader_changes,
			"proxysql_cluster_leader_changes_total",
			"Number of times this node observed an effective cluster leader change.",
			metric_tags {}
		),
#endif /* PROXYSQL40 */
	},
#ifdef PROXYSQL40
	cluster_gauge_vector {
		std::make_tuple (
			p_cluster_gauge::cluster_leader_status,
			"proxysql_cluster_leader_status",
			"1 when this node is the elected cluster leader, 0 otherwise.",
			metric_tags {}
		),
	}
#else
	cluster_gauge_vector {}
#endif /* PROXYSQL40 */
);

bool ProxySQL_Cluster::wait_monitor_threads(unsigned int timeout_ms) {
	const unsigned long long start = monotonic_time();
	while (monitor_threads_active.load() != 0) {
		const unsigned long long elapsed_ms = (monotonic_time() - start) / 1000;
		if (elapsed_ms > timeout_ms) {
			return false;
		}
		if (elapsed_ms > 2000) {
			interrupt_peer_connections();
		}
		usleep(10000);
	}
	return true;
}

ProxySQL_Cluster::ProxySQL_Cluster() : proxysql_servers_to_monitor(NULL) {
	pthread_mutex_init(&mutex,NULL);
	pthread_mutex_init(&update_mysql_query_rules_mutex,NULL);
	pthread_mutex_init(&update_runtime_mysql_servers_mutex,NULL);
	pthread_mutex_init(&update_mysql_servers_v2_mutex, NULL);
	pthread_mutex_init(&update_mysql_users_mutex,NULL);
	pthread_mutex_init(&update_proxysql_servers_mutex,NULL);
	pthread_mutex_init(&update_mysql_variables_mutex,NULL);
	pthread_mutex_init(&admin_mysql_ifaces_mutex,NULL);
	admin_mysql_ifaces = strdup((char *)""); // always initialized
	cluster_username = strdup((char *)"");
	cluster_password = strdup((char *)"");
	cluster_check_interval_ms = 1000;
#ifdef PROXYSQL40
	cluster_leader_election = 0;
	cluster_leader_node_timeout_ms = 3000;
	cluster_leader_grace_ms = 3000;
	leader_hostname = NULL;
	leader_port = 0;
	leader_next_check_at = 0;
	pthread_mutex_init(&leader_mutex, NULL);
#endif /* PROXYSQL40 */
	cluster_check_status_frequency = 10;
	cluster_mysql_query_rules_diffs_before_sync = 3;
	cluster_mysql_servers_diffs_before_sync = 3;
	cluster_mysql_users_diffs_before_sync = 3;
	cluster_proxysql_servers_diffs_before_sync = 3;
	cluster_mysql_variables_diffs_before_sync = 3;
	cluster_ldap_variables_diffs_before_sync = 3;
	cluster_admin_variables_diffs_before_sync = 3;
	cluster_pgsql_query_rules_diffs_before_sync = 3;
	cluster_pgsql_servers_diffs_before_sync = 3;
	cluster_pgsql_users_diffs_before_sync = 3;
	cluster_pgsql_variables_diffs_before_sync = 3;
	cluster_mysql_query_rules_save_to_disk = true;
	cluster_mysql_servers_save_to_disk = true;
	cluster_mysql_users_save_to_disk = true;
	cluster_proxysql_servers_save_to_disk = true;
	cluster_mysql_servers_sync_algorithm = 1;
	init_prometheus_counter_array<cluster_metrics_map_idx, p_cluster_counter>(cluster_metrics_map, this->metrics.p_counter_array);
	init_prometheus_gauge_array<cluster_metrics_map_idx, p_cluster_gauge>(cluster_metrics_map, this->metrics.p_gauge_array);
}

ProxySQL_Cluster::~ProxySQL_Cluster() {
	if (cluster_username) {
		free(cluster_username);
		cluster_username = NULL;
	}
	if (cluster_password) {
		free(cluster_password);
		cluster_password = NULL;
	}
	if (admin_mysql_ifaces) {
		free(admin_mysql_ifaces);
		admin_mysql_ifaces = NULL;
	}
#ifdef PROXYSQL40
	if (leader_hostname) {
		free(leader_hostname);
		leader_hostname = NULL;
	}
#endif /* PROXYSQL40 */
}

void ProxySQL_Cluster::p_update_metrics() {
#ifdef PROXYSQL40
	const auto timeout_us = static_cast<unsigned long long>(
		__sync_fetch_and_add(&cluster_leader_node_timeout_ms, 0)) * 1000ULL;
	this->nodes.update_prometheus_nodes_metrics(timeout_us);
#else
	this->nodes.update_prometheus_nodes_metrics();
#endif /* PROXYSQL40 */
#ifdef PROXYSQL40
	metrics.p_gauge_array[p_cluster_gauge::cluster_leader_status]->Set(is_leader() ? 1 : 0);
#endif /* PROXYSQL40 */
};
#ifdef PROXYSQL40

void ProxySQL_Cluster::leader_election_tick(unsigned long long curtime_us) {
	if (curtime_us < leader_next_check_at) return;
	leader_next_check_at = curtime_us + 500000; // evaluate at most every 500ms
	int enabled = __sync_fetch_and_add(&cluster_leader_election, 0);
	cluster_creds_t creds = get_credentials();
	bool clustering_active = (creds.user.empty() == false);
	bool am_leader_or_standalone = true;
	if (enabled == 0 || clustering_active == false) {
		pthread_mutex_lock(&leader_mutex);
		leader_state.reset();
		if (leader_hostname) { free(leader_hostname); leader_hostname = NULL; }
		leader_port = 0;
		pthread_mutex_unlock(&leader_mutex);
	} else {
		unsigned long long timeout_us = (unsigned long long)__sync_fetch_and_add(&cluster_leader_node_timeout_ms, 0) * 1000ULL;
		unsigned long long grace_ms = (unsigned long long)__sync_fetch_and_add(&cluster_leader_grace_ms, 0);
		std::vector<Cluster_Leader_Candidate> candidates = nodes.get_leader_candidates(timeout_us);
		if (candidates.empty()) {
			// proxysql_servers is empty: standalone behavior
			pthread_mutex_lock(&leader_mutex);
			leader_state.reset();
			if (leader_hostname) { free(leader_hostname); leader_hostname = NULL; }
			leader_port = 0;
			pthread_mutex_unlock(&leader_mutex);
		} else {
			int idx = cluster_elect_leader(candidates);
			std::string computed = (idx >= 0 ? candidates[idx].uuid : "");
			pthread_mutex_lock(&leader_mutex);
			bool changed = leader_state.update(computed, curtime_us / 1000, grace_ms);
			if (changed) {
				if (leader_hostname) { free(leader_hostname); leader_hostname = NULL; }
				leader_port = 0;
				if (idx >= 0 && leader_state.current_leader_uuid == candidates[idx].uuid) {
					leader_hostname = strdup(candidates[idx].hostname.c_str());
					leader_port = candidates[idx].port;
				}
				proxy_info("Cluster leader changed: new leader is %s (%s:%d)\n",
					(leader_state.current_leader_uuid.empty() ? "NONE" : leader_state.current_leader_uuid.c_str()),
					(leader_hostname ? leader_hostname : ""), leader_port);
				metrics.p_counter_array[p_cluster_counter::cluster_leader_changes]->Increment();
			}
			am_leader_or_standalone = (GloVars.uuid && leader_state.current_leader_uuid == GloVars.uuid);
			pthread_mutex_unlock(&leader_mutex);
		}
	}
	GloAdmin->set_cluster_follower(enabled != 0 && clustering_active && am_leader_or_standalone == false);
}

bool ProxySQL_Cluster::is_leader() {
	pthread_mutex_lock(&leader_mutex);
	bool r = (GloVars.uuid && leader_state.current_leader_uuid.empty() == false && leader_state.current_leader_uuid == GloVars.uuid);
	pthread_mutex_unlock(&leader_mutex);
	return r;
}

void ProxySQL_Cluster::get_leader_info(std::string& hostname, int& port, std::string& uuid) {
	pthread_mutex_lock(&leader_mutex);
	hostname = (leader_hostname ? leader_hostname : "");
	port = leader_port;
	uuid = leader_state.current_leader_uuid;
	pthread_mutex_unlock(&leader_mutex);
}
#endif /* PROXYSQL40 */

// this function returns credentials to the caller, used by monitoring threads
cluster_creds_t ProxySQL_Cluster::get_credentials() {
	pthread_mutex_lock(&mutex);
	const string user { cluster_username };
	const string pass { cluster_password };
	pthread_mutex_unlock(&mutex);

	return { user, pass };
}

void ProxySQL_Cluster::set_username(char *_username) {
	char *username = strdup(_username);
	if (username == NULL) {
		return;
	}
	pthread_mutex_lock(&mutex);
	free(cluster_username);
	cluster_username = username;
	pthread_mutex_unlock(&mutex);
}

void ProxySQL_Cluster::set_password(char *_password) {
	char *password = strdup(_password);
	if (password == NULL) {
		return;
	}
	pthread_mutex_lock(&mutex);
	free(cluster_password);
	cluster_password = password;
	pthread_mutex_unlock(&mutex);
}

void ProxySQL_Cluster::set_admin_mysql_ifaces(char *value) {
	pthread_mutex_lock(&admin_mysql_ifaces_mutex);
	free(admin_mysql_ifaces);
	admin_mysql_ifaces=strdup(value);
	pthread_mutex_unlock(&admin_mysql_ifaces_mutex);
}

void ProxySQL_Cluster::print_version() {
  fprintf(stderr,"Standard ProxySQL Cluster rev. %s -- %s -- %s\n", PROXYSQL_CLUSTER_VERSION, __FILE__, __TIMESTAMP__);
};

void ProxySQL_Cluster::thread_ending(pthread_t _t) {
	pthread_mutex_lock(&mutex);
	term_threads.push_back(_t);
	pthread_mutex_unlock(&mutex);
}

void ProxySQL_Cluster::join_term_thread() {
	pthread_mutex_lock(&mutex);
	while (!term_threads.empty()) {
		pthread_t t = term_threads.back();
		term_threads.pop_back();
		pthread_join(t,NULL);
	}
	pthread_mutex_unlock(&mutex);
}

ProxySQL_Node_Address::ProxySQL_Node_Address(char* h, uint16_t p) : ProxySQL_Node_Address(h, p, NULL) {
	// resolving DNS if available in Cache
	resolve_hostname();
}
ProxySQL_Node_Address::ProxySQL_Node_Address(char* h, uint16_t p, char* ip) {
	hostname = strdup(h);
	ip_addr = NULL;
	if (ip) {
		ip_addr = strdup(ip);
	}
	admin_mysql_ifaces = NULL;
	port = p;
	uuid = NULL;
	hash = 0;
}
ProxySQL_Node_Address::~ProxySQL_Node_Address() {
	if (hostname) free(hostname);
	if (uuid) free(uuid);
	if (admin_mysql_ifaces) free(admin_mysql_ifaces);
	if (ip_addr) free(ip_addr);
}
const char* ProxySQL_Node_Address::get_host_address() const {
	const char* host_address = hostname;

	if (ip_addr)
		host_address = ip_addr;

	return host_address;
}
/*
 * Unified Pull Framework for ProxySQL Cluster Synchronization
 *
 * This framework provides a data-driven approach to unify all pull_*_from_peer functions,
 * reducing code duplication and improving maintainability.
 */


void ProxySQL_Node_Address::resolve_hostname() {
	if (ip_addr) {
		free(ip_addr);
		ip_addr = NULL;
	}
	if (hostname && port) {
		size_t ip_count = 0;
		const std::string& ip = MySQL_Monitor::dns_lookup(hostname, false, &ip_count);

		if (ip_count > 1) {
			proxy_error("Proxy cluster node '%s' has more than one ('%ld') mapped IP address. It is recommended to provide IP address or domain with one resolvable IP address.\n",
				hostname, ip_count);
		}

		if (ip.empty() == false) {
			ip_addr = strdup(ip.c_str());
		}
	}
}
