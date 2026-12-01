"""Prepare a new factory CSV with overlapping or retired OTA release trust."""

import argparse
import csv
import os
from pathlib import Path
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def normalized_key(pem):
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("expected a P-256 public key")
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def advance(rows, stage=None):
    if not rows or rows[0] != ["key", "type", "encoding", "value"] or any(
        len(row) != 4 for row in rows
    ):
        raise ValueError("expected an ESP-IDF factory CSV")
    boards = [index for index, row in enumerate(rows) if row[:2] == ["board", "namespace"]]
    if len(boards) != 1:
        raise ValueError("expected one board namespace")
    start = boards[0] + 1
    end = next((index for index in range(start, len(rows)) if rows[index][1] == "namespace"), len(rows))
    fields = {}
    for index in range(start, end):
        key, kind, encoding, value = rows[index]
        if key in ("time_pub", "release_pub", "release_next"):
            if key in fields or (kind, encoding) != ("data", "string"):
                raise ValueError(f"invalid {key} factory field")
            fields[key] = index, normalized_key(value.encode("ascii"))
    if "release_pub" not in fields:
        raise ValueError("expected a factory release key")
    position, current = fields["release_pub"]
    clock = fields.get("time_pub", (None, None))[1]
    staged_position, staged = fields.get("release_next", (None, None))
    if current == clock:
        raise ValueError("the clock key and release key must differ")
    if stage is None:
        if staged is None or staged in (current, clock):
            raise ValueError("retirement requires a distinct staged key")
        result = rows.copy()
        result[position] = ["release_pub", "data", "string", staged.decode("ascii")]
        del result[staged_position]
        return result
    candidate = normalized_key(stage)
    if candidate in (current, clock):
        raise ValueError("the next key must differ from the release and clock keys")
    if staged is not None:
        raise ValueError("the factory CSV already has a staged key")
    extra = ["release_next", "data", "string", candidate.decode("ascii")]
    return rows[:end] + [extra] + rows[end:]


def write_factory(source, output, pending):
    with source.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    stage = pending.read_bytes() if pending is not None else None
    updated = advance(rows, stage)
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
        csv.writer(handle).writerows(updated)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--factory-in", type=Path, required=True)
    parser.add_argument("--factory-out", type=Path, required=True)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--stage", type=Path, help="public PEM for the next release key")
    operation.add_argument("--retire", action="store_true", help="keep only the staged release key")
    args = parser.parse_args()
    try:
        write_factory(args.factory_in, args.factory_out, args.stage)
    except (OSError, ValueError, csv.Error) as error:
        print(f"Release trust file was not prepared: {error}", file=sys.stderr)
        return 1
    print(args.factory_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
