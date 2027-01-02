# Query function analysis

ProxySQL 3.1 can expose the function names found in a query by ParserSQL. The
feature is independent of the command classifier. Both settings are integers:
`0` disables analysis (the default), and `1` enables it.
Enable it for either protocol in the admin interface:

```sql
SET mysql-query_processor_function_analysis = 1;
LOAD MYSQL VARIABLES TO RUNTIME;
SET pgsql-query_processor_function_analysis = 1;
LOAD PGSQL VARIABLES TO RUNTIME;
```

The query processor analyzes the original SQL, or the effective SQL after a
query-rule rewrite. Prepared statements use their stored SQL and prepare-time
lexical settings. Function names are unique in AST traversal order, including
qualified names and quoted identifiers. The result does not resolve functions
against a particular server's catalog.

Internally, `Query_Processor_Output::function_analysis` holds an immutable
ParserSQL `FunctionAnalysis` result. A null result means analysis is disabled or
unavailable. The `names` vector can be empty, and `complete` indicates whether
ParserSQL could inspect the complete input. Partial parses, executable comments,
opaque procedural bodies, and dynamic SQL may yield incomplete analysis. An
empty incomplete result cannot establish an absence of calls. Session JSON
exposes available results under `qpo.function_analysis`.

Each worker caches results by exact SQL text and lexical mode. The per-protocol
`query_classification_cache_size` and `query_classification_cache_key_length`
settings bound the cache entry count and retained SQL key length. A size of zero
or a query exceeding the key-length limit bypasses caching while still allowing
analysis. SQL larger than 1 MiB returns incomplete analysis before parsing,
consistent with the worker parser memory budget. Turning the feature off
releases the worker's function cache at the next variable refresh.
