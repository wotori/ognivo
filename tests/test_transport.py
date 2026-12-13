"""Native integration test for the deployed TCP session, RTU codec and frame reader."""

from contextlib import contextmanager
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
GREETING = bytes((3 + 19 * index) % 256 for index in range(36))
ACK = bytes.fromhex("05 00 8f ff")
RAW_SERVER, RAW_CLIENT, MODBUS_SERVER = 1, 2, 3


def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part:
            raise AssertionError(f"connection closed after {len(data)} of {size} bytes")
        data.extend(part)
    return bytes(data)


class GatewayTransportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        out = Path(tmp.name)
        cls.program = out / "session"
        subprocess.run([
            "cargo", "build", "--locked", "--release",
            "--target-dir", str(out / "native"), "--manifest-path", "firmware/rust/Cargo.toml",
        ], check=True, cwd=ROOT)
        subprocess.run([
            os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-Ifirmware/main",
            "tests/native_uart.c", "firmware/main/gateway_session.c", "firmware/main/rtu_io.c",
            str(out / "native/release/libognivo_device.a"), "-o", str(cls.program),
        ], check=True, cwd=ROOT)

    @contextmanager
    def gateway(self, mode, *, port=1, tcp_port=0, allowed_peer="127.0.0.1", sessions=1, ack=False, local_poll=False):
        host_uart, child_uart = socket.socketpair()
        with host_uart, child_uart:
            # Keep child_uart open until assertions finish, so no-data checks distinguish
            # a silent serial port from end-of-file after the worker exits.
            host_uart.settimeout(4)
            proc = subprocess.Popen([
                str(self.program), str(mode), str(port), str(tcp_port), allowed_peer,
                str(child_uart.fileno()), str(sessions), str(int(ack)), str(int(local_poll)),
            ], pass_fds=(child_uart.fileno(),), stdout=subprocess.PIPE, text=True)
            try:
                listen_port = None
                if mode != RAW_CLIENT:
                    listen_port = int(proc.stdout.readline())
                yield host_uart, listen_port, proc.stdout
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                proc.stdout.close()

    def raw_conversation(self, conn, uart, expect_ack):
        conn.settimeout(4)
        self.assertEqual(read_exact(conn, len(GREETING)), GREETING)
        downstream = bytes(range(256))
        if expect_ack:
            # Split the acknowledgment; its last byte and UART data share a single write.
            conn.sendall(ACK[:-1])
            conn.sendall(ACK[-1:] + downstream)
        else:
            conn.sendall(downstream)
        self.assertEqual(read_exact(uart, len(downstream)), downstream)
        upstream = b"\x00\xffrealtime\x7e"
        uart.sendall(upstream)
        self.assertEqual(read_exact(conn, len(upstream)), upstream)

    def test_outbound_raw_greeting_ack_and_new_session(self):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(4)
            with self.gateway(RAW_CLIENT, port=2, tcp_port=listener.getsockname()[1],
                              sessions=2, ack=True) as (uart, _, _):
                for _ in range(2):
                    conn, _ = listener.accept()
                    with conn:
                        self.raw_conversation(conn, uart, True)

    def test_inbound_raw_without_ack(self):
        with self.gateway(RAW_SERVER) as (uart, port, _):
            with socket.create_connection(("127.0.0.1", port), 4) as conn:
                self.raw_conversation(conn, uart, False)

    def test_wrong_or_missing_ack_closes_before_uart_write(self):
        with self.gateway(RAW_SERVER, sessions=2, ack=True) as (uart, port, _):
            for wrong in (True, False):
                with socket.create_connection(("127.0.0.1", port), 4) as conn:
                    self.assertEqual(read_exact(conn, len(GREETING)), GREETING)
                    if wrong:
                        conn.sendall(b"NOPE")
                    self.assertEqual(conn.recv(1), b"")
            self.assert_no_uart_data(uart)

    def test_source_filter_closes_unapproved_connection(self):
        with self.gateway(RAW_SERVER, allowed_peer="192.0.2.3") as (uart, port, _):
            with socket.create_connection(("127.0.0.1", port), 4) as conn:
                self.assertEqual(conn.recv(1), b"")
            self.assert_no_uart_data(uart)

    def assert_no_uart_data(self, uart):
        uart.settimeout(0.07)
        try:
            with self.assertRaises(socket.timeout):
                uart.recv(1)
        finally:
            uart.settimeout(4)

    def test_local_poll_contention_reports_busy_then_reuses_connection(self):
        # Let the real local SHT30 exchange run to its no-response timeout while
        # a TCP request competes for the same native test UART lease.
        request = bytes.fromhex("01 04 00 00 00 02")
        rtu_request = request + bytes.fromhex("71 cb")
        with self.gateway(MODBUS_SERVER, port=2, local_poll=True) as (uart, port, control):
            with socket.create_connection(("127.0.0.1", port), 4) as conn:
                self.assertEqual(read_exact(uart, 8), rtu_request)
                conn.sendall(bytes.fromhex("7b 01 00 00 00 06") + request)
                self.assertEqual(read_exact(conn, 9), bytes.fromhex("7b 01 00 00 00 03 01 84 06"))
                self.assert_no_uart_data(uart)
                self.assertTrue(select.select([control], [], [], 4)[0])
                self.assertEqual(control.readline(), "poll finished\n")
                conn.sendall(bytes.fromhex("7b 02 00 00 00 06") + request)
                self.assertEqual(read_exact(uart, 8), rtu_request)
                uart.sendall(bytes.fromhex("01 84 02 c2 c1"))
                self.assertEqual(read_exact(conn, 9), bytes.fromhex("7b 02 00 00 00 03 01 84 02"))

    def test_modbus_fragmentation_pipelining_and_recovery(self):
        # Independently fixed Unit 9 RTU vectors with low CRC byte first.
        read = bytes.fromhex("09 04 00 07 00 02")
        response = bytes.fromhex("09 04 04 a8 b0 12 ef")
        request_rtu = read + bytes.fromhex("c1 42")
        good_rtu = response + bytes.fromhex("1e ef")

        with self.gateway(MODBUS_SERVER, port=2) as (uart, port, _):
            with socket.create_connection(("127.0.0.1", port), 4) as conn:
                invalid_unit = bytes.fromhex("10 00 00 00 00 06 01 04 00 07 00 02")
                denied_write = bytes.fromhex("11 00 00 00 00 06 09 06 00 07 00 02")
                conn.sendall(invalid_unit + denied_write)
                expected = bytes.fromhex("10 00 00 00 00 03 01 84 0a 11 00 00 00 00 03 09 86 01")
                self.assertEqual(read_exact(conn, len(expected)), expected)
                self.assert_no_uart_data(uart)

                first = bytes.fromhex("32 19 00 00 00 06") + read
                second = bytes.fromhex("33 20 00 00 00 06") + read
                conn.sendall(first[:3])
                conn.sendall(first[3:] + second)
                self.assertEqual(read_exact(uart, 8), request_rtu)
                uart.sendall(good_rtu[:-1] + bytes([good_rtu[-1] ^ 1]))
                self.assertEqual(read_exact(conn, 9), bytes.fromhex("32 19 00 00 00 03 09 84 0b"))
                self.assertEqual(read_exact(uart, 8), request_rtu)
                uart.sendall(good_rtu)
                self.assertEqual(read_exact(conn, 13), bytes.fromhex("33 20 00 00 00 07") + response)

                conn.sendall(first)
                self.assertEqual(read_exact(uart, 8), request_rtu)
                uart.sendall(bytes.fromhex("09 84 02 43 03"))
                self.assertEqual(read_exact(conn, 9), bytes.fromhex("32 19 00 00 00 03 09 84 02"))


if __name__ == "__main__":
    unittest.main()
