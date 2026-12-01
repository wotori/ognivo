"""Create fresh bench credentials for an Ognivo site with WireGuard on its router."""

import argparse
import csv
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import subprocess
import sys

from bench_identity import build

PRIVATE_IPV4 = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def private_address(value):
    try:
        address = IPv4Address(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected an RFC 1918 IPv4 address") from None
    if not any(address in network for network in PRIVATE_IPV4):
        raise argparse.ArgumentTypeError("expected an RFC 1918 IPv4 address")
    return str(address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--relay-host", required=True, type=private_address)
    parser.add_argument("--relay-port", type=int, default=8443)
    parser.add_argument("--allow-relay-ip", type=private_address, action="append", default=[],
                        help="additional VPN relay IPv4 address provisioned alongside the primary")
    parser.add_argument("--vpn-source", type=private_address, action="append", required=True,
                        help="device source IPv4 as observed on the VPN relay")
    parser.add_argument("--time-port", type=int, required=True)
    parser.add_argument("--time-public-key", type=Path, required=True)
    parser.add_argument("--renew-port", type=int)
    args = parser.parse_args()
    if len(args.vpn_source) > 8 or len(set(args.vpn_source)) != len(args.vpn_source):
        parser.error("specify up to eight distinct VPN sources")
    relays = [args.relay_host, *args.allow_relay_ip]
    if len(relays) > 9 or len(set(relays)) != len(relays):
        parser.error("specify up to nine distinct relay IPv4 addresses including the primary")

    generator = Path(os.environ["IDF_PATH"]) / "components/nvs_flash/nvs_partition_generator/nvs_partition_gen.py"
    os.umask(0o077)
    build(args.directory, args.relay_host, args.relay_port, renew_port=args.renew_port,
          time_source=(args.time_port, args.time_public_key))
    factory = args.directory / "factory.csv"
    with factory.open("a", newline="") as handle:
        csv.writer(handle).writerow(["vpn_relay_ips", "data", "string", ",".join(relays)])
    registry = args.directory / "registry.json"
    entries = json.loads(registry.read_bytes())
    entries[0]["vpn_sources"] = args.vpn_source
    registry.write_text(json.dumps(entries, indent=2) + "\n")
    subprocess.run([sys.executable, str(generator), "generate", str(factory),
                    str(args.directory / "factory.bin"), "0x10000"], check=True)
    print("Private VPN bench material created in", args.directory)


if __name__ == "__main__":
    main()
