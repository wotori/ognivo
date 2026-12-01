"""Manage the public certificate fingerprints admitted by a single Ognivo relay."""

import argparse
import fcntl
import json
import os
import re
import stat
import tempfile
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID

MAX_PINS = 4
FIELD = "client_certificate_sha256"


def fingerprint(certificate_file, device):
    cert = x509.load_pem_x509_certificate(certificate_file.read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    ids = [uuid.UUID(value.removeprefix("urn:uuid:")) for value in
           san.get_values_for_type(x509.UniformResourceIdentifier) if value.startswith("urn:uuid:")]
    if ids != [device]:
        raise ValueError("certificate SAN must contain the selected device UUID")
    usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if ExtendedKeyUsageOID.CLIENT_AUTH not in usage:
        raise ValueError("certificate requires client authentication usage")
    return cert.fingerprint(hashes.SHA256()).hex()


def save_registry(registry, entries, original):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=registry.parent,
                                     prefix=f".{registry.name}.", delete=False) as out:
        temporary = Path(out.name)
        try:
            created = os.fstat(out.fileno())
            if (created.st_uid, created.st_gid) != (original.st_uid, original.st_gid):
                os.fchown(out.fileno(), original.st_uid, original.st_gid)
            os.fchmod(out.fileno(), stat.S_IMODE(original.st_mode))
            json.dump(entries, out, ensure_ascii=False, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
            os.replace(temporary, registry)
            directory = os.open(registry.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def update(registry, device, action, pin):
    registry = registry.resolve(strict=True)
    lock_path = registry.with_name(f".{registry.name}.lock")
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600), "r+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with registry.open(encoding="utf-8") as source:
            original = os.fstat(source.fileno())
            entries = json.load(source)
        if not isinstance(entries, list):
            raise ValueError("expected a registry list")
        selected = [row for row in entries if uuid.UUID(row["device_id"]) == device]
        if len(selected) != 1:
            raise ValueError("expected exactly one registry entry for the device")
        unit = selected[0]
        current = unit.get(FIELD, [])
        if not isinstance(current, list) or any(
            not isinstance(item, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", item) for item in current
        ) or len(current) > MAX_PINS:
            raise ValueError("invalid certificate policy in registry")
        updated = [item.lower() for item in current]
        if len(set(updated)) != len(updated):
            raise ValueError("registry contains duplicate fingerprints")
        if action == "allow":
            if pin not in updated:
                if len(updated) == MAX_PINS:
                    raise ValueError("device already has four allowed certificates")
                updated.append(pin)
        elif pin is None:
            updated.clear()
        else:
            if FIELD not in unit:
                raise ValueError("select the allowed certificate first or revoke all certificates")
            updated = [item for item in updated if item != pin]
        if FIELD in unit and current == updated:
            return False
        unit[FIELD] = updated
        save_registry(registry, entries, original)
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("device_id", type=uuid.UUID)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("allow").add_argument("certificate", type=Path, help="public leaf PEM")
    revoke = commands.add_parser("revoke").add_mutually_exclusive_group(required=True)
    revoke.add_argument("--certificate", type=Path, help="public leaf PEM")
    revoke.add_argument("--sha256", type=str.lower, help="64 hexadecimal characters")
    revoke.add_argument("--all", action="store_true", help="deny every certificate for the selected device")
    args = parser.parse_args()
    try:
        pin = fingerprint(args.certificate, args.device_id) if args.certificate else args.sha256
        if pin is not None and not re.fullmatch(r"[a-f0-9]{64}", pin):
            raise ValueError("invalid SHA-256 fingerprint")
        changed = update(args.registry, args.device_id, args.action, pin)
    except (KeyError, OSError, TypeError, ValueError, x509.ExtensionNotFound) as error:
        parser.error(str(error))
    print("Registry updated. Send SIGHUP to relay to apply it." if changed else "Registry already matches.")


if __name__ == "__main__":
    main()
