"""Create the signed manifest accepted by the G1 bench firmware, using a separate release key."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

def segment(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")

def sign(image,version,key,epoch=0,*,release_id=None):
    if not 0<len(image)<=4194304 or len(image)<288 or image[0]!=0xe9 or image[32:36]!=bytes.fromhex("3254cdab"):
        raise ValueError("expected an ESP-IDF application image")
    def text(offset):
        return image[offset:offset+32].split(b"\0",1)[0].decode("ascii")
    if text(48)!=version or text(80)!="ognivo-puls-g1" or int.from_bytes(image[36:40],"little")!=epoch:
        raise ValueError("application project, version or security epoch differs")
    release_id = "ognivo-puls-g1-" + version if release_id is None else release_id
    if release_id in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", release_id):
        raise ValueError("invalid release ID")
    manifest={"release_id":release_id,"model":"ognivo-puls-g1","hw_revisions":["bench-1"],
              "version":version,"channel":"development","image_size":len(image),"sha256":hashlib.sha256(image).hexdigest(),"secure_version":epoch}
    def encode(v):
        return segment(json.dumps(v,separators=(",",":")).encode())
    message=encode({"alg":"ES256","kid":"bench-release"})+b"."+encode(manifest)
    if not isinstance(key,ec.EllipticCurvePrivateKey) or not isinstance(key.curve,ec.SECP256R1):
        raise ValueError("expected P-256 release key")
    r,s=decode_dss_signature(key.sign(message,ec.ECDSA(hashes.SHA256())))
    return message+b"."+segment(r.to_bytes(32,"big")+s.to_bytes(32,"big"))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("image",type=Path);p.add_argument("key",type=Path);p.add_argument("output",type=Path)
    p.add_argument("--version",required=True);p.add_argument("--epoch",type=int,default=0)
    p.add_argument("--release-id", help="distinct catalogue ID for this signed release")
    a=p.parse_args()
    token=sign(a.image.read_bytes(),a.version,serialization.load_pem_private_key(a.key.read_bytes(),password=None),a.epoch,
               release_id=a.release_id)
    a.output.write_bytes(token+b"\n")
