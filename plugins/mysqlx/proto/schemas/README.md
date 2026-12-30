# MySQL X protocol schemas

These eight `.proto` files are copied verbatim from [MySQL Connector/Python 8.4.0](https://github.com/mysql/mysql-connector-python/tree/dc71cebe53615110ff00dbb8b629f5457ece1ddb/mysqlx-connector-python/src/mysqlxpb/mysqlx/protocol), commit `dc71cebe53615110ff00dbb8b629f5457ece1ddb`. They carry Oracle's GPLv2 license with the additional permissions stated in each file, including the [Universal FOSS Exception, version 1.0](https://oss.oracle.com/licenses/universal-foss-exception/). The applicable product licensing section, including the full GPLv2 text and Universal FOSS Exception, is retained in `LICENSE.txt` from the [upstream licensing manual](https://github.com/mysql/mysql-connector-python/blob/dc71cebe53615110ff00dbb8b629f5457ece1ddb/LICENSE.txt). Keep those notices with the schemas and generated code.

The generated C++ interface files in the parent directory are derived from these schemas using protoc 3.21.12, the version of Protocol Buffers vendored by ProxySQL. To regenerate from the repository root:

```bash
protoc --version  # libprotoc 3.21.12
protoc --proto_path=plugins/mysqlx/proto/schemas \
    --cpp_out=plugins/mysqlx/proto \
    plugins/mysqlx/proto/schemas/*.proto
```
