"""Exercise Secure Boot V2 preflight with built images and temporary test keys."""

import argparse
import json
from pathlib import Path
import shutil
import struct
import sys
from tempfile import TemporaryDirectory
import zlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from verify_secure_boot import SECTOR_SIZE, sdk, verify


def test_key(directory, name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pem, public = (directory / f"{name}{ext}" for ext in (".key", ".pub.pem"))
    with pem.open("xb") as output:
        pem.chmod(0o600)
        output.write(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ))
    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return pem, public


def sign(original, output, *keys):
    sdk("-m", "espsecure", "sign_data", "--version", 2, "--keyfile", *keys, "--output", output, original)


def rejects(args, message):
    try:
        verify(*args)
    except ValueError as error:
        assert message in str(error), error
    else:
        raise AssertionError(f"expected rejection for {message}")


def exercise(build, recovery_build, folder):
    primary_key, primary_pub = test_key(folder, "primary")
    recovery_key, recovery_pub = test_key(folder, "recovery")
    bootloader, app, recovery = (folder / f"{name}.bin" for name in ("bootloader", "app", "recovery"))
    sign(build / "bootloader-unsigned.bin", bootloader, primary_key, recovery_key)
    sign(build / "app-unsigned.bin", app, primary_key)
    sign(recovery_build / "app-unsigned.bin", recovery, recovery_key)
    args = (build, recovery_build, bootloader, app, recovery, primary_pub, recovery_pub)
    report = verify(*args)
    assert report["application"]["build_id"] != report["recovery"]["build_id"]
    assert report["bootloader"]["signers"] == [report["application"]["signer"], report["recovery"]["signer"]]

    output = folder / "preflight.json"
    cli = (
        Path(__file__).resolve().parents[1] / "tools/verify_secure_boot.py",
        "--build", build, "--recovery-build", recovery_build,
        "--bootloader", bootloader, "--app", app, "--recovery", recovery,
        "--primary-key", primary_pub, "--recovery-key", recovery_pub, "--out", output,
    )
    sdk(*cli)
    assert json.loads(output.read_text()) == report

    wrong_key = folder / "wrong-key.bin"
    sign(recovery_build / "app-unsigned.bin", wrong_key, primary_key)
    rejects((*args[:4], wrong_key, *args[5:]), "unexpected signature block or signer")
    no_recovery = folder / "no-recovery.bin"
    sign(build / "bootloader-unsigned.bin", no_recovery, primary_key)
    rejects((*args[:2], no_recovery, *args[3:]), "unexpected signature block or signer")

    changed = bytearray(app.read_bytes())
    changed[512] ^= 1
    corrupted = folder / "corrupted.bin"
    corrupted.write_bytes(changed)
    rejects((*args[:3], corrupted, *args[4:]), "differs from the unsigned candidate")
    changed = bytearray(app.read_bytes())
    changed[-SECTOR_SIZE + 812] ^= 1
    corrupted.write_bytes(changed)
    rejects((*args[:3], corrupted, *args[4:]), "unexpected signature block or signer")
    signature_start = len(changed) - SECTOR_SIZE
    signature_crc = signature_start + 1196
    struct.pack_into("<I", changed, signature_crc, zlib.crc32(changed[signature_start:signature_crc]))
    corrupted.write_bytes(changed)
    rejects((*args[:3], corrupted, *args[4:]), "Signature could not be verified")

    changed = bytearray(app.read_bytes())
    changed[-1] = 0
    corrupted.write_bytes(changed)
    rejects((*args[:3], corrupted, *args[4:]), "unexpected signature block or signer")

    bad_build = folder / "bad-build"
    shutil.copytree(build, bad_build)
    initial_ota = bad_build / "ota-data-initial.bin"
    original_ota = initial_ota.read_bytes()
    initial_ota.write_bytes(b"\0" * len(original_ota))
    rejects((bad_build, *args[1:]), "erased initial OTA data")
    initial_ota.write_bytes(original_ota)
    unpadded = bad_build / "app-unsigned.bin"
    unpadded.write_bytes(unpadded.read_bytes()[:-SECTOR_SIZE])
    sign(unpadded, corrupted, primary_key)
    rejects((bad_build, *args[1:3], corrupted, *args[4:]), "required 65536-byte padding")

    assert all(path.stat().st_size % SECTOR_SIZE == 0 for path in (bootloader, app, recovery))
    print("Secure Boot V2: primary and recovery keys, layout, image signatures and rejection checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("recovery_build", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        exercise(args.build, args.recovery_build, Path(directory))
