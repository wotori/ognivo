"""HTTPS access shared by the isolated Fleet bench scenarios."""

from datetime import datetime, timedelta, timezone
from http.client import HTTPException
import ssl
from urllib.parse import urlsplit

from bench_soak import append, error_code

TRANSPORT_ERRORS = (OSError, HTTPException)


def https_host(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment
            or parsed.port == 0):
        raise ValueError("expected an HTTPS origin")
    return parsed.netloc


def expiry(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(timespec="seconds")


class Fleet:
    def __init__(self, gateway, device, token, *, kind):
        self.gateway = gateway
        self.device = device
        self.kind = kind
        self.path = f"/api/v1/devices/{device}"
        self.authorization = {"Authorization": "Bearer " + token}

    def request(self, method, route, status, body=None, **headers):
        return self.gateway.request(
            method, self.path + route, status, body, headers={**self.authorization, **headers},
        )

    def config(self):
        return self.request("GET", "/config", 200)

    def job(self, job):
        result, _ = self.request("GET", f"/jobs/{job}", 200)
        if result["job_id"] != job or result["kind"] != self.kind:
            raise ValueError("Fleet returned a different job")
        return result

    def submit(self, method, path, job, body, report, **headers):
        try:
            result, _ = self.request(method, path, 202, body, **{"Idempotency-Key": job, **headers})
        except TRANSPORT_ERRORS as error:
            if isinstance(error, ssl.SSLError) and not isinstance(error, ssl.SSLEOFError):
                raise
            # A lost reply does not establish whether Fleet stored the write.
            self.gateway.connection.close()
            append(report, "submission_uncertain", job_id=job, code=error_code(error))
            return
        if result["job_id"] != job or result["kind"] != self.kind:
            raise ValueError("Fleet acknowledged a different job")
