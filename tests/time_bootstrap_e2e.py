"""Check the optional relay time source with independent ECDSA verification."""

import csv
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from bench_identity import build


def exchange(address, request):
    with socket.create_connection(address, timeout=3) as connection:
        connection.sendall(request[:16])
        connection.sendall(request[16:])
        with connection.makefile("rb") as stream:
            return stream.read(113)


def verify(public_key, request, response):
    if len(response) != 112 or response[:40] != request:
        raise ValueError("unmatched time proof")
    r = int.from_bytes(response[48:80], "big")
    s = int.from_bytes(response[80:], "big")
    public_key.verify(encode_dss_signature(r, s), response[:48], ec.ECDSA(hashes.SHA256()))
    return int.from_bytes(response[40:48], "big", signed=True)


def main(binary):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        private = ec.generate_private_key(ec.SECP256R1())
        private_path = root / "time.key"
        private_path.touch(mode=0o600)
        private_path.write_bytes(private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        public_path = root / "time.pub.pem"
        public_path.write_bytes(private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
        with subprocess.Popen(
            [binary, "serve-time", "127.0.0.1:0", str(private_path)],
            stderr=subprocess.PIPE,
            text=True,
        ) as signer:
            try:
                host, port_text = signer.stderr.readline().removeprefix("time source listening ").strip().split(":")
                address = (host, int(port_text))
                profile = root / "device"
                build(profile, host, 8443, time_source=(address[1], public_path))
                with (profile / "factory.csv").open(newline="") as rows:
                    settings = {row["key"]: row["value"] for row in csv.DictReader(rows)}
                assert settings["time_port"] == port_text
                assert settings["time_pub"] != settings["release_pub"]
                pinned = serialization.load_pem_public_key(settings["time_pub"].encode())

                request = b"OGTIME01" + bytes(range(32))
                next_request = b"OGTIME01" + bytes(range(1, 33))
                proof = exchange(address, request)
                assert abs(verify(pinned, request, proof) - time.time()) < 3
                assert verify(pinned, next_request, exchange(address, next_request)) > 0
                assert exchange(address, b"INVALID!" + request[8:]) == b""

                wrong_key = ec.generate_private_key(ec.SECP256R1()).public_key()
                tampered = proof[:47] + bytes([proof[47] ^ 1]) + proof[48:]
                for key, challenge, response, error in (
                    (pinned, next_request, proof, ValueError),
                    (pinned, request, tampered, InvalidSignature),
                    (wrong_key, request, proof, InvalidSignature),
                ):
                    try:
                        verify(key, challenge, response)
                    except error:
                        pass
                    else:
                        raise AssertionError("accepted invalid time proof")
                with socket.create_connection(address, timeout=3) as connection:
                    connection.sendall(request[:8])
                    assert connection.recv(1) == b"", "signer kept an incomplete request open"
            finally:
                signer.terminate()
                signer.wait(timeout=5)
    print("signed time: factory pin, UTC, fresh challenge, invalid proofs and request timeout passed")


if __name__ == "__main__":
    main(sys.argv[1])
