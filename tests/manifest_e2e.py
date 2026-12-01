"""Проверяет образ ESP32 с тем же парсером Rust и адаптером mbedTLS, что и прошивка."""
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
    next_key=ec.generate_private_key(ec.SECP256R1())
    next_public=next_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    next_token=sign(image,version,next_key,release_id="next-key-release")
    with tempfile.TemporaryDirectory() as d:
        host=Path(d)
        (host/"src").mkdir()
        if sys.platform=="darwin":
            mbed=subprocess.check_output(["brew","--prefix","mbedtls@3"],text=True).strip()
            include=["-I"+mbed+"/include"]
            libraries=["-L"+mbed+"/lib"]
        else:
            include=shlex.split(subprocess.check_output(["pkg-config","--cflags","mbedcrypto"],text=True))
            libraries=shlex.split(subprocess.check_output(["pkg-config","--libs-only-L","mbedcrypto"],text=True))
        object_file=host/"signature.o"
        subprocess.run([os.getenv("CC","cc"),"-fPIC","-c",str(root/"firmware/main/signature.c"),
                        *include,"-o",str(object_file)],check=True)
        (host/"Cargo.toml").write_text(
            '[package]\nname = "ognivo-manifest-test"\nversion = "0.0.0"\nedition = "2021"\n'
            '[lib]\ncrate-type = ["cdylib"]\n[dependencies]\n'
            f'gateway-protocol = {{ path = {json.dumps(str(root/"crates/gateway-protocol"))} }}\n'
        )
        (host/"src/lib.rs").write_text(
            f'#[path = {json.dumps(str(root/"firmware/rust/src/crypto.rs"))}]\nmod crypto;\n'
            f'#[path = {json.dumps(str(root/"firmware/rust/src/manifest.rs"))}]\nmod manifest;\n'
            'use core::ffi::c_char;\n'
            'extern "C" { fn p256_public_key_distinct(a: *const c_char, b: *const c_char) -> bool; }\n'
            '#[no_mangle] pub unsafe extern "C" fn compare_keys(a: *const c_char, b: *const c_char) -> bool {\n'
            '    p256_public_key_distinct(a, b)\n}\n'
        )
        flags=["-C",f"link-arg={object_file}","-l","dylib=mbedcrypto"]
        for search in libraries:
            flags += ["-L","native="+search[2:]]
        subprocess.run(["cargo","build","--release","--manifest-path",str(host/"Cargo.toml"),"--target-dir",str(host/"target")],
                       env=os.environ|{"CARGO_ENCODED_RUSTFLAGS":"\x1f".join(flags)},check=True)
        ext="dylib" if sys.platform=="darwin" else "so"
        library=C.CDLL(str(host/"target/release"/f"libognivo_manifest_test.{ext}"))
        verify=library.manifest_verify
        verify.argtypes=[C.c_char_p,C.c_char_p,C.c_char_p,C.c_char_p,C.POINTER(Manifest)];verify.restype=C.c_bool
        distinct=library.compare_keys
        distinct.argtypes=[C.c_char_p,C.c_char_p];distinct.restype=C.c_bool
        def check(token,expected,release=None,*,primary=public,next_pem=None):
            m=Manifest()
            assert verify(token,primary,next_pem,release,C.byref(m))==expected
            if expected:
                assert m.size==len(image) and bytes(m.sha)==hashlib.sha256(image).digest() and m.version.decode()==version
        check(token,True)
        check(token,True,f"ognivo-puls-g1-{version}".encode())
        check(token,False,b"another-release")
        assert distinct(public, next_public)
        assert distinct(public, b"")
        assert not distinct(public, public.replace(b"\n", b"\r\n"))
        assert not distinct(b"malformed key", next_public)
        check(next_token,False)
        check(next_token,True,next_pem=next_public)
        check(next_token,True,b"next-key-release",next_pem=next_public)
        check(token,True,next_pem=next_public)
        check(next_token,False,b"another-release",next_pem=next_public)
        check(token,False,primary=next_public)
        check(next_token,True,primary=next_public)
        h,b,s=token.split(b".")
        def resign(header,body):
            msg=segment(json.dumps(header).encode())+b"."+segment(json.dumps(body).encode())
            r,s=decode_dss_signature(key.sign(msg,ec.ECDSA(hashes.SHA256())))
            return msg+b"."+segment(r.to_bytes(32,"big")+s.to_bytes(32,"big"))
        body=json.loads(base64.urlsafe_b64decode(b+b"==="))
        for diff in [{"model":"other"},{"image_size":4194305},{"channel":"stable"},{"hw_revisions":["other"]},{"secure_version":-1},{"version":"1.0.0\0ignored"},{"release_id":"../release"}]:
            check(resign({"alg":"ES256","kid":"bench-release"},body|diff),False)
        check(resign({"alg":"none","kid":"bench-release"},body),False)
        check(h+b"."+b+b"."+segment(bytes(64)),False)
        check(sign(image,version,ec.generate_private_key(ec.SECP256R1())),False)
        check(b"junk",False)
    print("Validated device JWS verifier, invalid manifests, overlap and retired release key")

if __name__=="__main__":
    run()
