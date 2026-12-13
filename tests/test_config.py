"""Host checks of the exact firmware settings codec using the ESP-IDF cJSON source."""
import ctypes
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / "firmware/main"


class ConfigTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sdk = Path(os.environ.get("IDF_PATH", ROOT / ".local/esp-idf"))
        cjson = sdk / "components/json/cJSON"
        if not (cjson / "cJSON.c").is_file():
            raise RuntimeError("Set IDF_PATH to the ESP-IDF v5.4.5 checkout, or run tools/setup.sh.")
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        so = Path(cls.temp.name) / "config.so"
        subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-fPIC", "-shared", "-I", str(MAIN), "-I", str(cjson),
                        str(MAIN / "config_json.c"), str(cjson / "cJSON.c"), "-lm", "-o", str(so)],
                       check=True)
        cls.lib = ctypes.CDLL(str(so))
        cls.lib.config_defaults.argtypes = [ctypes.c_void_p]
        cls.lib.config_defaults.restype = None
        cls.lib.config_parse.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
        cls.lib.config_parse.restype = ctypes.c_char_p
        cls.lib.config_format.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        cls.lib.config_format.restype = ctypes.c_bool

    def setUp(self):
        self.storage = ctypes.create_string_buffer(2048)
        self.lib.config_defaults(self.storage)
        self.config = self.formatted()

    def formatted(self):
        buf = ctypes.create_string_buffer(2048)
        self.assertTrue(self.lib.config_format(self.storage, buf, len(buf)))
        return json.loads(buf.value)

    def read(self, config):
        data = json.dumps(config, separators=(",", ":")).encode()
        return self.lib.config_parse(data, self.storage)

    def test_factory_and_round_trip(self):
        self.assertFalse(self.config["poll_sht30"])
        self.assertEqual([p["mode"] for p in self.config["ports"]], ["disabled", "disabled"])
        self.assertIsNone(self.read(self.config))
        self.config["ports"][0].update(mode="raw_client", peer_ipv4="192.0.2.9", baud=19200,
                                       parity="E", identification_hex="00a7FF", ack_hex="c2")
        self.config["ports"][1].update(mode="modbus_server", peer_ipv4="192.0.2.11", modbus_unit=16)
        self.assertIsNone(self.read(self.config))
        self.config["ports"][0]["identification_hex"] = "00a7ff"
        self.assertEqual(self.formatted(), self.config)

    def test_bounds_and_atomic_failure(self):
        for p in self.config["ports"]:
            p.update(mode="raw_client", peer_ipv4="192.0.2.1", identification_hex="a5"*192, ack_hex="00"*64)
        self.assertIsNone(self.read(self.config))
        good = self.storage.raw
        for key, value in [("identification_hex", "a5"*193), ("identification_hex","abc"),
                           ("ack_hex", "aa"*65), ("peer_ipv4","224.1.2.3"), ("tcp_port",65536),
                           ("modbus_unit",0), ("baud",9600.1), ("parity","X"), ("stop_bits",3)]:
            with self.subTest(key=key, value=value):
                bad = self.formatted()
                bad["ports"][0][key] = value
                self.assertIsNotNone(self.read(bad))
                self.assertEqual(self.storage.raw, good)

    def test_duplicates_and_schema(self):
        raw = json.dumps(self.config, separators=(",", ":"))
        for invalid in [raw.replace('"version":1','"version":1,"version":1'),
                        raw.replace('"disabled"', '"disabled\\u0000tail"'),
                        raw + "{}", '{"x":' + "[" * 100 + "0" + "]"*100 + "}",
                        raw.replace('"tcp_port":4001','"other":4001')]:
            self.assertIsNotNone(self.lib.config_parse(invalid.encode(), self.storage))
        self.config["ports"][0].update(mode="modbus_server",peer_ipv4="192.0.2.9")
        self.assertIsNotNone(self.read(self.config))

    def test_port_conflict_and_polling(self):
        p0, p1 = self.config["ports"]
        p0.update(mode="raw_server", peer_ipv4="192.0.2.30", tcp_port=6100)
        p1.update(mode="modbus_server", peer_ipv4="192.0.2.30", tcp_port=6100)
        self.assertIsNotNone(self.read(self.config))
        p1["tcp_port"] = 1502
        self.config["poll_sht30"] = True
        self.assertIsNone(self.read(self.config))
        for key, value in [("modbus_unit",2),("baud",19200),("parity","E"),("mode","raw_server")]:
            with self.subTest(key=key):
                bad = self.formatted()
                bad["ports"][1][key] = value
                self.assertIsNotNone(self.read(bad))


if __name__ == "__main__":
    unittest.main()
