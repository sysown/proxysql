# TSDB in v4

This document describes the proposed plugin boundary and archival service.

v3.0 and v3.1 retain their existing Admin behavior and embedded SQLite TSDB. Cluster election, automatic follower read-only enforcement and cluster metric aggregation are v4 features.

## Ownership

Core owns cluster identity, election and authorization. A TSDB plugin owns sampling, backend probes, short-term SQLite storage, retention, cluster aggregation, query APIs and dashboard resources. The v3.1 embedded host and v4 plugin host use the same SQLite engine implementation; plugin-specific dependencies do not enter older builds.

The DuckDB plugin optionally provides analytical storage through a versioned in-process service. TSDB submits bounded batches and bounded queries, without using a public network listener or retaining DuckDB handles. Provider withdrawal drains outstanding calls before destroying the database. TSDB remains usable when DuckDB is absent or archival storage is disabled.

## Durability and query behavior

SQLite remains the durable recent-data buffer. Archive batches carry stable sample identities and are replay-safe. A checkpoint advances only after a successful archive commit. Unacknowledged batches survive restart; retention cannot silently remove them. Configured buffering limits expose backpressure rather than allowing unbounded disk use.

Queries combine disjoint recent and archived ranges with consistent node identities and aggregation semantics. The existing Admin stats_history view, REST endpoints and dashboard remain usable. Cluster export is versioned and paginated independently of the physical historical storage. A timestamp alone is not a sufficient replication cursor when one sample time contains more series than a batch can hold.

## Isolation and lifecycle

Runtime configuration is installed as a synchronized snapshot. Replication validates peer version and compatibility before importing data. Read-only enforcement applies to core configuration commands. Plugin Admin commands remain available by default; command-specific restrictions require a separate explicit policy. Plugin workers stop before their database handles or providers are destroyed; long-running analytical work has explicit memory, thread, duration and result-size limits.
