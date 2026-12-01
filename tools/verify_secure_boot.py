"""Verify an offline ESP32-S3 Secure Boot V2 and recovery image set."""

import argparse
import csv
from pathlib import Path
import json
import os
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from bench_probe import describe_image, fingerprint


SECTOR_SIZE = 4096
MMU_PAGE_SIZE = 65536
SIGNATURE_BLOCK_SIZE = 1216
PARTITION_TABLE_OFFSET = 0xC000


def sdk(*args):
    result = subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True)
    if result.returncode:
        raise ValueError((result.stderr or result.stdout).strip())
    return result.stdout


def public_digest(path):
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072:
        raise ValueError("expected a public RSA-3072 key")
    with TemporaryDirectory() as directory:
        output = Path(directory) / "digest"
        sdk("-m", "espsecure", "digest_sbv2_public_key", "--keyfile", path, "--output", output)
        digest = output.read_bytes()
    if len(digest) != 32:
        raise ValueError("unexpected Secure Boot V2 public key digest")
    return digest.hex()


def verify_image(path, unsigned, signers, limit, alignment=SECTOR_SIZE):
    original = unsigned.read_bytes()
    if not original or len(original) % alignment:
        raise ValueError(f"{unsigned.name} lacks the required {alignment}-byte padding")
    signed = path.read_bytes()
    if len(signed) > limit:
        raise ValueError(f"{path.name} does not fit its Secure Boot region")
    if len(signed) != len(original) + SECTOR_SIZE or signed[:-SECTOR_SIZE] != original:
        raise ValueError("signed payload differs from the unsigned candidate")
    info = sdk("-m", "espsecure", "signature_info_v2", path)
    digests = [
        digest.replace(" ", "")
        for digest in re.findall(r"^Public key digest for block \d+: ([0-9a-f ]+)$", info, re.MULTILINE)
    ]
    # The SDK stops at the first invalid block. Require the rest of the sector
    # to be erased so an unexpected signer cannot hide behind a gap.
    unused = signed[-SECTOR_SIZE + SIGNATURE_BLOCK_SIZE * len(signers):]
    if sorted(digests) != sorted(signers) or any(byte != 0xFF for byte in unused):
        raise ValueError(f"{path.name} has an unexpected signature block or signer")
    for key in signers.values():
        sdk("-m", "espsecure", "verify_signature", "--version", 2, "--keyfile", key, path)
    return signed


def partition_number(value):
    if value.endswith("K"):
        return int(value[:-1], 0) * 1024
    if value.endswith("M"):
        return int(value[:-1], 0) * 1024 * 1024
    return int(value, 0)


def ota_slots(table):
    generator = Path(os.environ["IDF_PATH"]) / "components/partition_table/gen_esp32part.py"
    decoded = sdk(generator, table)
    rows = csv.reader(line for line in decoded.splitlines() if not line.startswith("#"))
    partitions = {}
    for name, kind, subtype, offset, size, _ in rows:
        partitions[name] = (kind, subtype, partition_number(offset), partition_number(size))
    expected = {
        "ota_0": ("app", "ota_0", 0x10000, 0x400000),
        "ota_1": ("app", "ota_1", 0x410000, 0x400000),
        "nvs": ("data", "nvs", 0xFFB000, 0x5000),
        "otadata": ("data", "ota", 0xE000, 0x2000),
        "factory": ("data", "nvs", 0x810000, 0x10000),
        "runtime": ("data", "nvs", 0x820000, 0x20000),
        "spool": ("data", "nvs", 0x840000, 0x40000),
        "storage": ("data", "fat", 0x880000, 0x77B000),
    }
    if partitions != expected:
        raise ValueError("the signed set requires the Ognivo Secure Boot layout")
    return {name: partitions[name][2:] for name in ("ota_0", "ota_1")}


def verify(build, recovery_build, bootloader, app, recovery, primary_key, recovery_key):
    primary, secondary = map(public_digest, (primary_key, recovery_key))
    if primary == secondary:
        raise ValueError("provide distinct primary and recovery keys")
    table = build / "partition-table.bin"
    partition = table.read_bytes()
    if partition != (recovery_build / table.name).read_bytes():
        raise ValueError("recovery and primary builds use different partition tables")
    slots = ota_slots(table)
    ota_initial = (build / "ota-data-initial.bin").read_bytes()
    if ota_initial != b"\xff" * (2 * SECTOR_SIZE) or ota_initial != (recovery_build / "ota-data-initial.bin").read_bytes():
        raise ValueError("both packages must contain erased initial OTA data")
    limit = min(length for _, length in slots.values())
    loader = verify_image(bootloader, build / "bootloader-unsigned.bin",
                          {primary: primary_key, secondary: recovery_key}, PARTITION_TABLE_OFFSET)
    active = describe_image(verify_image(app, build / "app-unsigned.bin", {primary: primary_key}, limit, MMU_PAGE_SIZE))
    fallback = describe_image(verify_image(recovery, recovery_build / "app-unsigned.bin",
                                           {secondary: recovery_key}, limit, MMU_PAGE_SIZE))
    if active["build_id"] == fallback["build_id"]:
        raise ValueError("recovery must use a distinct Ognivo application build")
    return {
        "format": 1,
        "partition_table_offset": PARTITION_TABLE_OFFSET,
        "partition_table_sha256": fingerprint(partition),
        "ota_data_initial_sha256": fingerprint(ota_initial),
        "slots": {name: {"offset": offset, "bytes": length} for name, (offset, length) in slots.items()},
        "bootloader": {"bytes": len(loader), "sha256": fingerprint(loader), "signers": [primary, secondary]},
        "application": active | {"signer": primary},
        "recovery": fallback | {"signer": secondary},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "recovery-build", "bootloader", "app", "recovery", "primary-key", "recovery-key", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        result = verify(args.build, args.recovery_build, args.bootloader, args.app, args.recovery,
                        args.primary_key, args.recovery_key)
        with args.out.open("x") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
        print(args.out)
    except (KeyError, OSError, ValueError) as error:
        print(f"Secure Boot verification failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
