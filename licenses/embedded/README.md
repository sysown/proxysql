# Notices for embedded third-party code

The package notice bundle includes the license documents in this directory for code embedded directly in ProxySQL rather than supplied as a separate library archive.

- `khash`, `valgrind`, `libscram`, `google-cpp-btree`, `SpookyHash`, and `sha256crypt` retain the notices from their checked-in source headers. The SQLite and bundled MariaDB 3.3.8 zlib notices come from the corresponding vendored source archive headers.
- `nlohmann-json-3.11.2.txt` comes from [JSON for Modern C++ v3.11.2](https://github.com/nlohmann/json/blob/v3.11.2/LICENSE.MIT). `ezOptionParser.txt` retains the upstream [MIT license](https://github.com/chappjc/ezOptionParser/blob/f08d8cb7373ee8061d36ba877abbed961ccef817/MIT-LICENSE) and the additional copyright notice in the checked-in header.
- `chartjs-2.7.1.txt` comes from [Chart.js v2.7.1](https://github.com/chartjs/Chart.js/blob/v2.7.1/LICENSE.md). The Chart.js bundle includes Moment.js 2.18.1 and the chartjs-color, chartjs-color-string, color-convert and color-name modules. Their notice files are from the respective npm packages named by the files. `normalize.css` is identified as v3.0.3 in the embedded CSS bundle.
- Font Awesome 4.7.0's [upstream licensing declaration](https://github.com/FortAwesome/Font-Awesome/blob/v4.7.0/README.md#license) specifies MIT for CSS. Only the CSS is embedded here. Its attribution and MIT license text are retained in `font-awesome-4.7.0-css.txt`.
