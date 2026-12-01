"""Drive the relay console against a local HTTPS OIDC provider and signed tokens."""

import base64
import hashlib
import http.cookiejar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import (
    HTTPRedirectHandler, HTTPCookieProcessor, HTTPSHandler, ProxyHandler, Request, build_opener,
)
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from bench_identity import build


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def signed(key, claims):
    header = b64(b'{"alg":"RS256","kid":"oidc-test","typ":"JWT"}')
    payload = b64(json.dumps(claims, separators=(",", ":")).encode())
    message = f"{header}.{payload}".encode()
    signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload}.{b64(signature)}"


def jwk(key):
    numbers = key.public_key().public_numbers()
    return {
        "kty": "RSA", "kid": "oidc-test", "alg": "RS256", "use": "sig",
        "n": b64(numbers.n.to_bytes(256, "big")),
        "e": b64(numbers.e.to_bytes(3, "big")),
    }


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, obj, status=200):
        content = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        route = urlsplit(self.path)
        issuer = self.server.issuer
        if route.path == "/.well-known/openid-configuration":
            self.reply({
                "issuer": issuer,
                "authorization_endpoint": issuer + "/authorize",
                "token_endpoint": issuer + "/token",
                "jwks_uri": issuer + "/jwks",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                "code_challenge_methods_supported": ["S256"],
            })
        elif route.path == "/jwks":
            self.reply({"keys": [jwk(self.server.key)]})
        elif route.path == "/authorize":
            query = {name: values[0] for name, values in parse_qs(route.query).items()}
            assert query["client_id"] == "ognivo-console"
            assert query["response_type"] == "code"
            assert query["redirect_uri"] == self.server.callback
            assert query["code_challenge_method"] == "S256"
            assert query["nonce"] and query["state"]
            code = str(uuid.uuid4())
            self.server.pending[code] = query
            self.send_response(303)
            self.send_header("Location", query["redirect_uri"] + "?" + urlencode({
                "code": code, "state": query["state"], "iss": issuer,
            }))
            self.end_headers()
        else:
            self.reply({}, 404)

    def do_POST(self):
        if self.path != "/token":
            self.reply({}, 404)
            return
        assert self.headers["Authorization"] == "Basic " + base64.b64encode(
            b"ognivo-console:local-console-test-secret"
        ).decode()
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        query = self.server.pending.pop(form["code"][0])
        challenge = b64(hashlib.sha256(form["code_verifier"][0].encode()).digest())
        assert challenge == query["code_challenge"]
        assert form["redirect_uri"] == [query["redirect_uri"]]
        assert form["grant_type"] == ["authorization_code"]
        at = int(time.time())
        self.reply({
            "token_type": "Bearer",
            "expires_in": 300,
            "access_token": access_token(self.server, at),
            "id_token": signed(self.server.key, {
                "iss": self.server.issuer, "sub": "operator", "aud": "ognivo-console",
                "iat": at, "exp": at + 300, "nonce": query["nonce"],
                "name": "Test Operator",
            }),
        })


def access_token(provider, at, scopes="gateway.read gateway.diagnose gateway.enroll"):
    return signed(provider.key, {
        "iss": provider.issuer, "sub": "operator", "aud": "fleet",
        "iat": at, "exp": at + 300, "organization": "bench",
        "scope": scopes,
    })


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def run(relay):
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        device_id, _ = build(tmp / "gateway", "localhost", 8443)
        build(tmp / "issuer", "127.0.0.1", 8443)
        gateway = tmp / "gateway"
        issuer_files = tmp / "issuer"
        provider = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
        provider.issuer = f"https://127.0.0.1:{provider.server_port}"
        provider.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        provider.pending = {}
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(issuer_files / "relay.pem", issuer_files / "relay.key")
        provider.socket = tls.wrap_socket(provider.socket, server_side=True)
        provider_thread = threading.Thread(target=provider.serve_forever, daemon=True)
        public_key = tmp / "issuer.pub"
        public_key.write_bytes(provider.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
        client_secret = tmp / "client.secret"
        client_secret.write_text("local-console-test-secret\n")

        # Bind the test console port before passing it into the configured origin.
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        origin = f"https://localhost:{port}"
        provider.callback = origin + "/console/auth/callback"
        options = tmp / "fleet.json"
        options.write_text(json.dumps({
            "database": str(tmp / "fleet.sqlite"),
            "listen": f"127.0.0.1:{port}",
            "issuer": provider.issuer,
            "audience": "fleet",
            "issuer_public_pem": str(public_key),
            "enrollment_enabled": True,
            "certificate_renew_listen": "127.0.0.1:0",
            "console": {
                "origin": origin,
                "client_id": "ognivo-console",
                "client_secret_file": str(client_secret),
                "issuer_ca_file": str(issuer_files / "ca.pem"),
                "scopes": ["gateway.read", "gateway.diagnose", "gateway.enroll"],
                "assets": str(ROOT / "web" / "dist-fleet"),
            },
        }))
        process = subprocess.Popen(
            [relay, "127.0.0.1:0", gateway / "relay.pem", gateway / "relay.key",
             gateway / "ca.pem", gateway / "registry.json"],
            stderr=subprocess.PIPE, text=True,
            env=os.environ | {"OGNIVO_FLEET_CONFIG": str(options)},
        )
        try:
            ready = process.stderr.readline().strip()
            assert ready.startswith("fleet "), ready + process.stderr.read() if process.poll() else ready
            assert process.stderr.readline().startswith("certificate renewal ")
            assert process.stderr.readline().startswith("listening ")
            cookies = http.cookiejar.CookieJar()
            # Bench CAs share a subject. Select the test trust root by origin.
            def opener(trust):
                context = ssl.create_default_context(cafile=str(trust / "ca.pem"))
                return build_opener(
                    ProxyHandler({}), HTTPSHandler(context=context),
                    HTTPCookieProcessor(cookies), NoRedirect(),
                )

            browsers = {origin: opener(gateway), provider.issuer: opener(issuer_files)}

            def request(path, method="GET", body=None, headers=None):
                url = path if path.startswith("https://") else origin + path
                data = json.dumps(body).encode() if body is not None else None
                extra = {"Content-Type": "application/json"} if body is not None else {}
                target = urlsplit(url)
                browser = browsers[f"{target.scheme}://{target.netloc}"]
                try:
                    response = browser.open(Request(url, data, extra | (headers or {}), method=method), timeout=5)
                except HTTPError as error:
                    response = error
                with response:
                    return response.status, response.headers, response.read()

            assert request("/console/")[0] == 200
            assert "frame-ancestors 'none'" in request("/console/")[1]["Content-Security-Policy"]
            assert request("/console/app.js")[0] == 200
            token = access_token(provider, int(time.time()))
            assert request("/api/v1/console/session")[0] == 503
            assert request("/api/v1/devices", headers={"Authorization": f"Bearer {token}"})[0] == 200
            provider_thread.start()
            for _ in range(100):
                status, _, _ = request("/api/v1/console/session")
                if status != 503:
                    break
                time.sleep(0.05)
            assert status == 401
            status, headers, _ = request("/console/auth/login")
            assert status == 303 and "HttpOnly" in headers["Set-Cookie"]
            status, headers, _ = request(headers["Location"])
            assert status == 303
            callback = headers["Location"]
            status, headers, _ = request(callback)
            assert status == 303 and headers["Location"] == "/console/"
            assert len(headers.get_all("Set-Cookie")) == 2
            assert request(callback)[0] == 400

            status, headers, payload = request("/api/v1/console/session")
            session = json.loads(payload)
            assert status == 200 and headers["Cache-Control"] == "private, no-store"
            assert session["organization"] == "bench" and set(session["scopes"]) == {
                "gateway.read", "gateway.diagnose", "gateway.enroll",
            }
            assert set(session) == {"display_name", "organization", "scopes", "csrf_token"}
            assert request("/api/v1/devices")[0] == 200
            endpoint = f"/api/v1/devices/{device_id}/commands"
            job = {"kind": "diagnostics.collect", "expires_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 90),
            )}
            idempotency = {"Idempotency-Key": str(uuid.uuid4())}
            csrf = {"X-CSRF-Token": session["csrf_token"], "Origin": origin}
            assert request(endpoint, "POST", job, idempotency)[0] == 403
            assert request(endpoint, "POST", job, idempotency | csrf | {"Origin": provider.issuer})[0] == 403
            assert request(endpoint, "POST", job, idempotency | csrf)[0] == 202
            enrollment = f"/api/v1/devices/{device_id}/enrollments"
            assert request(enrollment, "POST", {"expires_at": job["expires_at"]})[0] == 403
            assert request(enrollment, "POST", {"expires_at": job["expires_at"]},
                           csrf | {"Origin": provider.issuer})[0] == 403
            status, headers, payload = request(enrollment, "POST", {"expires_at": job["expires_at"]}, csrf)
            assert status == 201 and headers["Cache-Control"] == "private, no-store"
            issued = json.loads(payload)
            assert len(issued["claim_token"]) == 43
            _, _, payload = request(enrollment)
            assert issued["claim_token"].encode() not in payload
            assert json.loads(payload)["items"][0]["state"] == "unclaimed"
            limited = access_token(provider, int(time.time()), scopes="gateway.read")
            assert request(enrollment, headers={"Authorization": f"Bearer {limited}"})[0] == 403
            rotations = f"/api/v1/devices/{device_id}/certificate-rotations"
            assert request(rotations, headers={"Authorization": f"Bearer {limited}"})[0] == 403
            assert json.loads(request(rotations)[2]) == {"items": []}
            rotation_request = {"expires_at": job["expires_at"]}
            assert request(rotations, "POST", rotation_request)[0] == 403
            status, headers, payload = request(rotations, "POST", rotation_request, csrf)
            assert status == 409 and headers["Cache-Control"] == "private, no-store"
            assert json.loads(payload)["code"] == "rotation_session_required"
            claim = f"{enrollment}/{issued['enrollment_id']}"
            assert request(claim, "DELETE", headers=csrf)[0] == 204
            assert json.loads(request(claim)[2])["state"] == "revoked"
            assert request(f"/api/v1/devices/{device_id}/releases")[0] == 403
            assert request("/api/v1/rollouts")[0] == 403
            assert request("/api/v1/rollouts", "POST", {"release_id": "unknown", "waves": [],
                           "expires_at": job["expires_at"]}, idempotency | csrf)[0] == 403
            assert request("/device/v1/releases/test/image")[0] == 401
            assert request("/api/v1/console/logout", "POST")[0] == 403
            assert request("/api/v1/console/logout", "POST", headers=csrf)[0] == 204
            assert request("/api/v1/console/session")[0] == 401
            token = access_token(provider, int(time.time()))
            assert request("/api/v1/devices", headers={"Authorization": f"Bearer {token}"})[0] == 200
        finally:
            process.terminate()
            process.wait(timeout=5)
            if provider_thread.is_alive():
                provider.shutdown()
                provider_thread.join(timeout=5)
            provider.server_close()
    print("Fleet console OIDC HTTPS, PKCE, CSRF, scoped enrollment and rotation, and logout passed")


if __name__ == "__main__":
    run(sys.argv[1])
