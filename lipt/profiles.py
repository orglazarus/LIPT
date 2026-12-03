# SPDX-License-Identifier: MPL-2.0
"""ML-DSA-65 signed public endpoint cache; local replacement and rollback checks."""
import asyncio
import base64
import binascii
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import tempfile

from cryptography.exceptions import InvalidSignature
from session import Endpoint
from wire import CARRIERS, AuthError, ProtocolError

DOMAIN = b"LIPT/2 profile\x00"


def issue(key, generation, expires, routes):
    body = json.dumps(dict(version=2, generation=generation, expires=expires, routes=routes),
                      sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return json.dumps({"body": body.decode("ascii"), "sig": base64.b64encode(
        key.sign(DOMAIN + body)).decode("ascii")}).encode("ascii")


class Profiles:
    """One writer per cache file, trusted OS storage for the cached version."""
    def __init__(self, public_key, cache):
        self.key, self.cache = public_key, Path(cache)

    def decode(self, raw):
        if len(raw) > 32768:
            raise ProtocolError("profile too large")
        try:
            outer = json.loads(raw)
            body = outer["body"].encode("ascii")
            self.key.verify(base64.b64decode(outer["sig"], validate=True), DOMAIN + body)
            obj = json.loads(body)
            if (obj["version"] != 2 or type(obj["generation"]) is not int or obj["generation"] < 1
                    or type(obj["expires"]) is not int or not 1 <= len(obj["routes"]) <= 16):
                raise ProtocolError("invalid profile fields")
            for route in obj["routes"]:
                if not isinstance(route["name"], str) or not route["name"].isascii() or not route["name"]:
                    raise ProtocolError("invalid TLS name")
                if not isinstance(route["ip"], str):
                    raise ProtocolError("IP must be an address literal")
                ipaddress.ip_address(route["ip"])
                if (type(route["port"]) is not int or not 1 <= route["port"] <= 65535
                        or route["alpn"] not in CARRIERS.get(route["mode"], ())):
                    raise ProtocolError("invalid endpoint")
            return obj
        except InvalidSignature as exc:
            raise AuthError("profile signature rejected") from exc
        except (KeyError, TypeError, AttributeError, ValueError, binascii.Error) as exc:
            raise ProtocolError("malformed profile") from exc

    def fresh(self, obj):
        if self.now() > obj["expires"] + 300:
            raise AuthError("profile expired")

    @staticmethod
    def now():
        return datetime.now(timezone.utc).timestamp()

    async def recover(self, fetch):
        """Expired cache is usable only to fetch a strictly newer signed profile."""
        old = self.decode(self.cache.read_bytes())
        if self.now() <= old["expires"] + 300:
            return self.endpoints()
        if self.now() > old["expires"] + 86400:
            raise AuthError("profile recovery window elapsed")
        async with asyncio.timeout(10):
            raw = await fetch(self.routes(old))
        new = self.decode(raw)
        if new["generation"] <= old["generation"] or new["expires"] <= self.now():
            raise AuthError("recovery requires a newer unexpired profile")
        self.install(raw)
        return self.endpoints()

    def install(self, raw):
        new = self.decode(raw)
        self.fresh(new)
        if self.cache.exists():
            old = self.decode(self.cache.read_bytes())
            if new["generation"] < old["generation"] or (
                    new["generation"] == old["generation"] and new != old):
                raise AuthError("profile rollback or version conflict")
        with tempfile.NamedTemporaryFile(dir=self.cache.parent, delete=False) as tmp:
            try:
                tmp.write(raw)
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp.close()
                os.replace(tmp.name, self.cache)
            finally:
                Path(tmp.name).unlink(missing_ok=True)

    def endpoints(self):
        obj = self.decode(self.cache.read_bytes())
        self.fresh(obj)
        return self.routes(obj)

    @staticmethod
    def routes(obj):
        return [Endpoint(r["ip"], r["port"], r["name"], r["mode"], r["alpn"]) for r in obj["routes"]]
