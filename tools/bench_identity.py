"""Create individual credentials for a private bench. Requires the ESP-IDF Python environment."""
import argparse
import csv
import hashlib
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PEM = serialization.Encoding.PEM

def issue(name, ca=None, usage=None, names=()):
    key = ec.generate_private_key(ec.SECP256R1())
    dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(dn).issuer_name(ca[1].subject if ca else dn)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=90))
               .add_extension(x509.BasicConstraints(ca=not ca, path_length=None if ca else 0), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                data_encipherment=False,key_agreement=False,key_cert_sign=not ca,crl_sign=not ca,
                                encipher_only=False,decipher_only=False), critical=True))
    if usage:
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return key, builder.sign(ca[0] if ca else key, hashes.SHA256())

def key_bytes(key):
    return key.private_bytes(PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption())

def time_settings(port, public_key):
    if not 1 <= port <= 65535:
        raise ValueError("invalid time source port")
    key = serialization.load_pem_public_key(public_key.read_bytes())
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("time source requires a P-256 public key")
    normalized = key.public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"time_port": str(port), "time_pub": normalized.decode("ascii")}


def build(directory, relay_host, relay_port, bench_peer=None, *, enroll_port=None, renew_port=None, time_source=None):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,126}",relay_host) or not 1<=relay_port<=65535:
        raise ValueError("invalid relay host or port")
    if enroll_port is not None and not 1 <= enroll_port <= 65535:
        raise ValueError("invalid enrollment port")
    if renew_port is not None and not 1 <= renew_port <= 65535:
        raise ValueError("invalid renewal port")
    if bench_peer:
        ipaddress.IPv4Address(bench_peer)
    time_profile = time_settings(*time_source) if time_source is not None else {}
    directory.mkdir(mode=0o700)
    device_id=str(uuid.uuid4())
    serial="G1-"+device_id[:8].upper()
    host=serial.lower()+".test"
    ca=issue("Ognivo isolated bench")
    try:
        relay_san=x509.IPAddress(ipaddress.ip_address(relay_host))
    except ValueError:
        relay_san=x509.DNSName(relay_host)
    relay=issue("relay",ca,ExtendedKeyUsageOID.SERVER_AUTH,[relay_san])
    device=issue(serial,ca,ExtendedKeyUsageOID.CLIENT_AUTH,[x509.UniformResourceIdentifier("urn:uuid:"+device_id)]) if enroll_port is None else None
    local=issue(host,ca,ExtendedKeyUsageOID.SERVER_AUTH,[x509.DNSName(host)])
    release=ec.generate_private_key(ec.SECP256R1())
    admin=secrets.token_urlsafe(20)
    salt=secrets.token_bytes(16)
    settings={"device_id":device_id,"serial":serial,"host":host,"relay_host":relay_host,
              "relay_port":str(relay_port),"ap_pass":secrets.token_urlsafe(16),
              "admin_salt":salt.hex(),"admin_hash":hashlib.pbkdf2_hmac("sha256",admin.encode(),salt,100000).hex(),
              "local_cert":local[1].public_bytes(PEM).decode(),"local_key":key_bytes(local[0]).decode(),
              "ca":ca[1].public_bytes(PEM).decode(),"release_pub":release.public_key().public_bytes(PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
    if device is not None:
        settings.update(client_cert=device[1].public_bytes(PEM).decode(), client_key=key_bytes(device[0]).decode())
    else:
        settings["enroll_port"]=str(enroll_port)
    if bench_peer:
        settings["bench_peer"]=bench_peer
    if renew_port is not None:
        settings["renew_port"] = str(renew_port)
    if time_profile.get("time_pub") == settings["release_pub"]:
        raise ValueError("time source and release keys must be distinct")
    settings.update(time_profile)
    files={"ca.pem":ca[1].public_bytes(PEM),"relay.pem":relay[1].public_bytes(PEM),"relay.key":key_bytes(relay[0]),
           "release.key":key_bytes(release),
           "registry.json":json.dumps([{"device_id":device_id,"serial":serial,
                                       "client_certificate_sha256":[device[1].fingerprint(hashes.SHA256()).hex()] if device else []}]).encode(),
           "installer.json":json.dumps({"host":host,"password":admin,"ssid":serial,"wifi_password":settings["ap_pass"]},indent=2).encode()}
    if device is not None:
        files.update({"device.pem": device[1].public_bytes(PEM), "device.key": key_bytes(device[0])})
    if device is None or renew_port is not None:
        files["issuer.key"] = key_bytes(ca[0])
    for path, data in files.items():
        (directory/path).write_bytes(data)
        (directory/path).chmod(0o600)
    with (directory/"factory.csv").open("w",newline="") as f:
        writer=csv.writer(f)
        writer.writerow(["key","type","encoding","value"])
        writer.writerow(["board","namespace","",""])
        for key,value in settings.items():
            writer.writerow([key,"data","string",value])
    return device_id,serial

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory",type=Path)
    p.add_argument("--relay-host",required=True)
    p.add_argument("--relay-port",type=int,default=8443)
    p.add_argument("--time-port", type=int, help="signed time service port on relay hosts")
    p.add_argument("--time-public-key", type=Path, help="dedicated P-256 public key for signed time")
    p.add_argument("--enroll-port", type=int, help="Fleet HTTPS port for on-device key enrollment")
    p.add_argument("--renew-port", type=int, help="dedicated relay mTLS port for credential rotation")
    p.add_argument("--bench-peer",help="enable direct TCP listeners for one trusted IPv4 host")
    args=p.parse_args()
    if (args.time_port is None) != (args.time_public_key is None):
        p.error("--time-port and --time-public-key must be supplied together")
    time_source = None if args.time_port is None else (args.time_port, args.time_public_key)
    os.umask(0o077)
    idf=Path(os.environ["IDF_PATH"])
    generator=idf/"components/nvs_flash/nvs_partition_generator/nvs_partition_gen.py"
    build(args.directory,args.relay_host,args.relay_port,args.bench_peer,
          enroll_port=args.enroll_port, renew_port=args.renew_port, time_source=time_source)
    subprocess.run([sys.executable,str(generator),"generate",str(args.directory/"factory.csv"),str(args.directory/"factory.bin"),"0x10000"],check=True)
    print("Private bench material created in",args.directory)

if __name__=="__main__":
    main()
