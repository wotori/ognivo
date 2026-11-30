"""Verify a real ESP32 app with the device's manifest.c, linked with host mbedTLS 3 and cJSON."""
import base64
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from sign_release import sign,segment

class Manifest(C.Structure):
    _fields_=[("size",C.c_uint32),("epoch",C.c_uint32),("sha",C.c_ubyte*32),("version",C.c_char*32)]

def run():
    root=Path(__file__).resolve().parents[1]
    image=Path(sys.argv[1]).read_bytes()
    key=ec.generate_private_key(ec.SECP256R1())
    public=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    version=(root/"VERSION").read_text().strip()
    token=sign(image,version,key)
    with tempfile.TemporaryDirectory() as d:
        lib=Path(d)/"libmanifest.so"
        if sys.platform=="darwin":
            brew=lambda name:subprocess.check_output(["brew","--prefix",name],text=True).strip()
            mbed,cjson=brew("mbedtls@3"),brew("cjson")
            flags=["-I"+mbed+"/include","-I"+cjson+"/include/cjson","-L"+mbed+"/lib","-L"+cjson+"/lib"]
        else:
            flags=shlex.split(subprocess.check_output(["pkg-config","--cflags","--libs","libcjson"],text=True))
        subprocess.run([os.getenv("CC","cc"),"-shared","-fPIC",str(root/"firmware/main/manifest.c"),*flags,
                        "-lcjson","-lmbedcrypto","-o",str(lib)],check=True)
        verify=C.CDLL(str(lib)).manifest_verify
        verify.argtypes=[C.c_char_p,C.c_char_p,C.POINTER(Manifest)];verify.restype=C.c_bool
        def check(token,expected):
            m=Manifest()
            assert verify(token,public,C.byref(m))==expected
            if expected:
                assert m.size==len(image) and bytes(m.sha)==hashlib.sha256(image).digest() and m.version.decode()==version
        check(token,True)
        h,b,s=token.split(b".")
        def resign(header,body):
            msg=segment(json.dumps(header).encode())+b"."+segment(json.dumps(body).encode())
            r,s=decode_dss_signature(key.sign(msg,ec.ECDSA(hashes.SHA256())))
            return msg+b"."+segment(r.to_bytes(32,"big")+s.to_bytes(32,"big"))
        body=json.loads(base64.urlsafe_b64decode(b+b"==="))
        for diff in [{"model":"other"},{"image_size":4194305},{"channel":"stable"},{"hw_revisions":["other"]},{"secure_version":-1}]:
            check(resign({"alg":"ES256","kid":"bench-release"},body|diff),False)
        check(resign({"alg":"none","kid":"bench-release"},body),False)
        check(h+b"."+b+b"."+segment(bytes(64)),False)
        check(sign(image,version,ec.generate_private_key(ec.SECP256R1())),False)
        check(b"junk",False)
    print("Validated device JWS verifier against the built ESP32 image and 9 invalid manifests")

if __name__=="__main__":
    run()
