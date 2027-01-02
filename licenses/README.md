# Binary distribution licenses

Package builds stage the project license, third-party notices and exact Git source revision using `tools/stage-package-licenses.py`. The notice manifest identifies the vendored archives and license files used by each release tier. ClickHouse-specific notices follow the PROXYSQLCLICKHOUSE build setting, which defaults to enabled. The v4.0 bundle also covers DuckDB and its bundled dependencies for the optional DuckDB plugin. Staging reads the original source archives and checked-in notice files, and fails if a listed license file is missing.

DEB and RPM packages install the documents under `/usr/share/licenses/proxysql/`. The Linux runtime tarball includes them at its root. Separate symbol packages contain the same notices. DEB copyright documents include source-specific copyright and license metadata generated from the same manifest. Package entrypoints verify that each document in the finished artifact matches the staged file.

When updating a dependency, review its license and any bundled third-party notices and update `tools/package-license-manifest.json` for the pinned source version. Review the manifest when introducing a new runtime dependency, TLS provider or packaged plugin. The `embedded/` directory documents libraries and assets incorporated directly in ProxySQL source files. Keep those upstream notices with the source.

The `SOURCE` document points to the exact Git revision used by the build. When publishing binary packages or images, provide clear corresponding-source download directions and ensure the complete source, dependency patches and build recipes for that release remain available.
