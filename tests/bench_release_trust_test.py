import csv
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from bench_release_trust import advance, write_factory


def public_key():
    return ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )


class ReleaseTrustTest(unittest.TestCase):
    def setUp(self):
        self.current = public_key()
        self.next = public_key()
        self.clock = public_key()
        self.rows = [
            ["key", "type", "encoding", "value"],
            ["board", "namespace", "", ""],
            ["release_pub", "data", "string", self.current.decode()],
            ["device_id", "data", "string", "fixture"],
            ["time_pub", "data", "string", self.clock.decode()],
            ["extra", "namespace", "", ""],
            ["release_pub", "data", "string", "unrelated"],
        ]

    def test_stage_then_retire_preserves_unrelated_factory_settings(self):
        staged = advance(self.rows, self.next)
        self.assertEqual(staged[:-3] + staged[-2:], self.rows)
        self.assertEqual(staged[-3], ["release_next", "data", "string", self.next.decode()])
        retired = advance(staged)
        expected = self.rows.copy()
        expected[2] = ["release_pub", "data", "string", self.next.decode()]
        self.assertEqual(retired, expected)
        self.assertEqual(self.rows[2][3], self.current.decode())

    def test_refuses_reused_or_unstaged_keys(self):
        for key in (self.current.replace(b"\n", b"\r\n"), self.clock):
            with self.assertRaisesRegex(ValueError, "next key must differ"):
                advance(self.rows, key)
        with self.assertRaisesRegex(ValueError, "requires a distinct staged key"):
            advance(self.rows)
        with self.assertRaisesRegex(ValueError, "already has a staged key"):
            advance(advance(self.rows, self.next), public_key())

    def test_output_is_exclusive_and_restricts_read_access(self):
        with TemporaryDirectory() as directory:
            source, output, key = (Path(directory) / name for name in ("source", "output", "key"))
            with source.open("w", newline="") as handle:
                csv.writer(handle).writerows(self.rows)
            key.write_bytes(self.next)
            write_factory(source, output, key)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            before = output.read_bytes()
            with self.assertRaises(FileExistsError):
                write_factory(source, output, key)
            self.assertEqual(output.read_bytes(), before)
