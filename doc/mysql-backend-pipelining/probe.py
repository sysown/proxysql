"""Check backend assumptions directly against a disposable local MySQL 8.0 server.

Run as a non-root user with mysqld and openssl on PATH. Install the zstd CLI for the
optional Zstandard cases. Only the fixed, small packets in this experiment
are supported. The probe connects directly to the disposable server.
"""

import itertools
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import zlib
from contextlib import contextmanager
from pathlib import Path


READER_PASSWORD = secrets.token_hex(16)


def check(condition, detail):
    if not condition:
        raise AssertionError(detail)


@contextmanager
def server(port=None, reservation=None):
    with tempfile.TemporaryDirectory(prefix="mysql-pipeline-") as directory:
        path = Path(directory)
        sock = str(path / "mysql.sock")
        args = ["mysqld", "--no-defaults", "--datadir=" + str(path / "data"),
                "--socket=" + sock, "--pid-file=" + str(path / "server.pid"),
                "--skip-networking", "--mysqlx=OFF", "--skip-log-bin",
                "--performance-schema=OFF", "--innodb-buffer-pool-size=32M"]
        subprocess.run(args + ["--initialize-insecure"], check=True, timeout=90)
        # Issue a certificate for the actual test endpoint using the disposable
        # MySQL-generated CA, so the wire probe can verify the server identity.
        data = path / "data"
        csr = path / "server.csr"
        extensions = path / "server-cert.ext"
        extensions.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
        subprocess.run(["openssl", "req", "-new", "-key", data / "server-key.pem",
                        "-subj", "/CN=localhost", "-out", csr], check=True)
        subprocess.run(["openssl", "x509", "-req", "-in", csr, "-CA", data / "ca.pem",
                        "-CAkey", data / "ca-key.pem", "-set_serial", "1", "-days", "1",
                        "-extfile", extensions, "-out", data / "server-cert.pem"], check=True)
        if port:
            args.remove("--skip-networking")
            args += ["--bind-address=127.0.0.1", f"--port={port}", "--skip-name-resolve"]
        if reservation is not None:
            reservation.close()
        process = subprocess.Popen(args)
        try:
            for _ in range(300):
                if process.poll() is not None:
                    raise RuntimeError("mysqld exited during startup")
                with socket.socket(socket.AF_UNIX) as ready:
                    if ready.connect_ex(sock) == 0:
                        break
                time.sleep(0.1)
            else:
                raise TimeoutError("mysqld startup")
            yield sock, str(path / "data/ca.pem")
        finally:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


@contextmanager
def tcp_server():
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
        with server(port, reservation) as (sock, ca):
            yield sock, ca, port


def uint(data):
    return int.from_bytes(data, "little")


def header(size, seq):
    return size.to_bytes(3, "little") + bytes([seq])


def packet(data, seq):
    return header(len(data), seq) + data


def zstd(data, decompress=False):
    # Optional CLI keeps this standalone probe free of Python package dependencies.
    args = ["zstd", "-qc", "--single-thread", "-d" if decompress else "-3"]
    return subprocess.run(args, input=data, capture_output=True, check=True, timeout=5).stdout


def envelope(data, codec):
    # One compressed-protocol frame per command, even in one TLS write.
    packed = zstd(data) if codec == "zstd" else zlib.compress(data)
    if len(packed) < len(data):
        return header(len(packed), 0) + len(data).to_bytes(3, "little") + packed
    return header(len(data), 0) + bytes(3) + data


class Wire:
    def __init__(self, sock, expected_status=2):
        self.sock = sock
        self.expected_status = expected_status  # AUTOCOMMIT and IN_TRANS bits
        self.codec = None
        self.buffer = bytearray()
        self.inflated = 0

    def read(self, size):
        while len(self.buffer) < size:
            if self.codec:
                header = self.raw(7)
                check(header[3] == self.outer, ("outer sequence", header))
                self.outer = (self.outer + 1) & 0xff
                body = self.raw(uint(header[:3]))
                size_out = uint(header[4:])
                if size_out:
                    body = zstd(body, decompress=True) if self.codec == "zstd" else zlib.decompress(body)
                    check(len(body) == size_out, "decompressed size")
                    self.inflated += 1
                self.buffer.extend(body)
            else:
                self.buffer.extend(self.raw(size - len(self.buffer)))
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def raw(self, size):
        data = bytearray()
        while len(data) < size:
            part = self.sock.recv(size - len(data))
            if not part:
                raise EOFError("backend closed")
            data.extend(part)
        return bytes(data)

    def start_response(self):
        check(not self.buffer, "unexpected trailing data")
        self.inner = self.outer = 1

    def next_packet(self):
        header = self.read(4)
        check(header[3] == self.inner, ("inner sequence", self.inner, header))
        self.inner = (self.inner + 1) & 0xff
        return self.read(uint(header[:3]))

    def connect(self, address, ca, tls, codec, modern):
        self.sock.settimeout(5)
        self.sock.connect(address)
        self.inner = 0
        greeting = self.next_packet()
        check(greeting[0] == 10, greeting)
        # LONG_PASSWORD, LONG_FLAG, PROTOCOL_41, TRANSACTIONS, SECURE_CONNECTION, PLUGIN_AUTH
        caps = 1 | 4 | 512 | 8192 | 32768 | (1 << 19)
        caps |= (tls << 11) | (modern << 24)
        caps |= {None: 0, "zlib": 1 << 5, "zstd": 1 << 26}[codec]
        caps |= (1 << 16) | (1 << 17)  # multi-statements and multi-results for the control
        pos = greeting.index(0, 1) + 1 + 4 + 8 + 1
        offered = uint(greeting[pos:pos + 2] + greeting[pos + 5:pos + 7])
        check(caps & offered == caps, ("server flags", hex(offered)))
        prefix = struct.pack("<IIB23x", caps, 1 << 24, 45)
        if tls:
            self.sock.sendall(packet(prefix, self.inner))
            self.inner += 1
            context = ssl.create_default_context(cafile=ca)
            self.sock = context.wrap_socket(self.sock, server_hostname="localhost")
        auth = prefix + b"root\0\0caching_sha2_password\0"
        if codec == "zstd":
            auth += b"\x03"  # compression level
        self.sock.sendall(packet(auth, self.inner))
        self.inner += 1
        reply = self.next_packet()
        check(reply[0] == 0, reply)
        self.codec = codec
        self.modern = modern

    def send(self, commands):
        frames = [packet(cmd, 0) for cmd in commands]
        if self.codec:
            frames = [envelope(frame, self.codec) for frame in frames]
        self.sock.sendall(b"".join(frames))

    def definitions(self, count):
        fields = []
        for _ in range(count):
            field = self.next_packet()
            check(field.startswith(b"\x03def"), field)
            fields.append(field)
        if count and not self.modern:
            self.terminator(self.next_packet())
        return fields

    def terminator(self, data):
        if self.modern:
            check(data[:3] == b"\xfe\0\0" and len(data) == 7, data)
            status, warnings = struct.unpack("<HH", data[3:])
        else:
            check(data[:1] == b"\xfe" and len(data) == 5, data)
            warnings, status = struct.unpack("<HH", data[1:])
        check(status & 3 == self.expected_status, ("transaction status", status, self.expected_status))
        return status, warnings

    def result(self, count):
        self.start_response()
        first = self.next_packet()
        check(first == bytes([count]), first)
        self.definitions(count)
        rows = []
        while True:
            data = self.next_packet()
            if data[0] == 0xfe:
                status, warnings = self.terminator(data)
                check(not status & 8, "unexpected MORE")
                return rows, warnings
            check(data[0] != 0xff, data)
            rows.append(data)

    def prepare(self, sql=b"SELECT CAST(? AS SIGNED)", column_type=None):
        self.send([b"\x16" + sql])
        self.start_response()
        ok = self.next_packet()
        check(ok[0] == 0 and ok[5:9] == b"\1\0\1\0", ok)
        self.definitions(1)  # parameter
        field, = self.definitions(1)  # column
        if column_type is not None:
            pos = 0
            for _ in range(6):
                size = field[pos]
                check(size < 251, field)  # fixture identifiers are short
                pos += 1 + size
            check(field[pos + 7] == column_type, ('column type', column_type, field))
        return ok[1:5]


def eof_control(wire):
    """Translate a fixed two-result reply and compare with a native capture later."""
    wire.send([b"\x03SELECT '' AS a; SELECT NULL AS b", b"\x03SELECT 42"])
    wire.start_response()
    original, converted = [], []
    for row in (b"\x00", b"\xfb"):
        count, field = wire.next_packet(), wire.next_packet()
        check(count == b"\x01" and field.startswith(b"\x03def"), (count, field))
        original.extend([count, field])
        converted.extend([count, field])
        if not wire.modern:
            metadata = wire.next_packet()
            wire.terminator(metadata)
            original.append(metadata)
        data, end = wire.next_packet(), wire.next_packet()
        check(data == row, data)
        original.extend([data, end])
        status, warnings = wire.terminator(end)
        check(bool(status & 8) == (row == b"\x00"), ("MORE", status))
        if wire.codec and status & 8:
            # MySQL 8.0 flushes between these results and synchronizes the
            # next inner sequence with the compressed packet number.
            check(not wire.buffer and wire.outer == 2, "unexpected compressed result boundary")
            wire.inner = wire.outer
        if wire.modern:
            converted.append(struct.pack("<BHH", 0xfe, 0, status))
            converted.extend([data, struct.pack("<BHH", 0xfe, warnings, status)])
        else:
            converted.extend([data, struct.pack("<BHHH", 0xfe, 0, status, warnings)])
    check(wire.result(1) == ([b"\x02" + b"42"], 0), "next command lost alignment")

    def resequence(payloads):
        return b"".join(packet(data, seq) for seq, data in enumerate(payloads, 1))

    return resequence(original), resequence(converted)


def exercise(wire):
    statement = wire.prepare()
    # Send all 64 before reading. Alternate text and binary rows with unique
    # values. Include a real SQL error between two successes.
    commands, expected = [], []
    for i in range(64):
        if i == 31:
            commands.append(b"\x03SELECT FROM")
            expected.append(None)
        elif i % 2:
            commands.append(b"\x17" + statement + struct.pack("<BIBBHQ", 0, 1, 0, 1, 8, i))
            expected.append(b"\0\0" + struct.pack("<Q", i))
        else:
            value = str(i).encode() + b"x" * 150
            commands.append(b"\x03SELECT '" + value + b"'")
            expected.append(bytes([len(value)]) + value)
    wire.send(commands)
    for i, row in enumerate(expected):
        if row is None:
            wire.start_response()
            err = wire.next_packet()
            check(err[:9] == b"\xff" + struct.pack("<H", 1064) + b"#42000", err)
        else:
            rows, warnings = wire.result(1)
            check(rows == [row] and warnings == 0, (i, rows, warnings))
    if wire.codec:
        check(wire.inflated > 0, "no compressed payload received")

    # Control and counterexample. A table read replaces prior diagnostics.
    warn = b"\x03SELECT CAST('oops' AS UNSIGNED)"
    show = b"\x03SHOW WARNINGS"
    clean = b"\x03SELECT 1 FROM mysql.user LIMIT 1"
    wire.send([warn, show, warn, clean, show])
    for step in (0, 1):
        rows, warnings = wire.result(1)
        check(rows == [b"\x01" + b"0"] and warnings == 1, (rows, warnings))
        if step:
            check(wire.result(1) == ([b"\x01" + b"1"], 0), "intervening read")
        diagnostics, _ = wire.result(3)
        check(len(diagnostics) == 1 - step, diagnostics)
    captures = eof_control(wire)
    check(not wire.buffer, "trailing bytes")
    wire.send([b"\x01"])
    return captures


if __name__ == "__main__":
    with server() as instance:
        captures = {}
        codecs = [None, "zlib"]
        if shutil.which("zstd"):
            codecs.append("zstd")
        else:
            print("SKIP zstd (CLI not installed)")
        for modes in itertools.product((False, True), codecs, (False, True)):
            client = Wire(socket.socket(socket.AF_UNIX))
            try:
                client.connect(*instance, *modes)
                captures[modes] = exercise(client)
                print("PASS tls=%d codec=%s deprecate_eof=%d" % modes, flush=True)
            finally:
                client.sock.close()
        for modes, (_, converted) in captures.items():
            native, _ = captures[False, None, not modes[2]]
            check(converted == native, ("EOF conversion", modes, converted, native))
        print("PASS both EOF conversions match native packets on all tested transports")
