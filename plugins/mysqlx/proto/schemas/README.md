# MySQL X protocol schemas

These eight `.proto` files are copied verbatim from [MySQL Connector/Python 8.4.0](https://github.com/mysql/mysql-connector-python/tree/dc71cebe53615110ff00dbb8b629f5457ece1ddb/mysqlx-connector-python/src/mysqlxpb/mysqlx/protocol), commit `dc71cebe53615110ff00dbb8b629f5457ece1ddb`. They carry Oracle's GPLv2 license with the additional permissions stated in each file, including the [Universal FOSS Exception, version 1.0](https://oss.oracle.com/licenses/universal-foss-exception/). The applicable product licensing section, including the full GPLv2 text and Universal FOSS Exception, is retained in `LICENSE.txt` from the [upstream licensing manual](https://github.com/mysql/mysql-connector-python/blob/dc71cebe53615110ff00dbb8b629f5457ece1ddb/LICENSE.txt). Keep those notices with the schemas and generated code.

The generated C++ interface files in the parent directory use protoc 3.21.12, the version of Protocol Buffers vendored by ProxySQL. The normal dependency build produces the runtime library without the compiler. If you do not already have the exact compiler, build it from the vendored source archive in a separate directory. From the repository root:

```bash
BUILD_DIR=$(mktemp -d "${TMPDIR:-$PWD}/mysqlx-protoc.XXXXXX")
tar -xzf deps/protobuf/protobuf-3.21.12.tar.gz -C "$BUILD_DIR"
cmake -S "$BUILD_DIR/protobuf-3.21.12" -B "$BUILD_DIR/build" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$BUILD_DIR/install" \
    -Dprotobuf_BUILD_TESTS=OFF \
    -Dprotobuf_BUILD_CONFORMANCE=OFF \
    -Dprotobuf_BUILD_EXAMPLES=OFF \
    -Dprotobuf_BUILD_PROTOC_BINARIES=ON \
    -Dprotobuf_BUILD_LIBPROTOC=ON \
    -Dprotobuf_BUILD_SHARED_LIBS=OFF \
    -Dprotobuf_WITH_ZLIB=OFF
cmake --build "$BUILD_DIR/build" --parallel 4
cmake --install "$BUILD_DIR/build"
PROTOC="$BUILD_DIR/install/bin/protoc" bash plugins/mysqlx/proto/regenerate.sh
```

If protoc 3.21.12 is already on `PATH`, run `bash plugins/mysqlx/proto/regenerate.sh`. The script checks the exact compiler version before regenerating any files. Set `PROTOC` to its executable path when using a compiler outside `PATH`.
