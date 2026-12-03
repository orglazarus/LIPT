# SPDX-License-Identifier: MPL-2.0
"""Grant/revoke semantics and capacity of a pool without changing a host service."""
import json
import base64
import os
from hashlib import sha256
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import admin


class Administration(unittest.TestCase):
    def test_repeat_install_preserves_grants_and_validates_listener(self):
        enroll = dict(gateway=dict(role="gateway", internet=True, public_h2=True, cert="Y2VydA=="),
                      tokens=[base64.b64encode(b"t"*32).decode()])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root/"pool"
            unit = root/"pool.service"
            with patch.object(admin.subprocess, "check_output", return_value=b""), \
                    patch.object(admin.subprocess, "run", return_value=CompletedProcess([],0,b"ciphertext")) as run, \
                    patch.object(admin, "wait_ready") as ready:
                for _ in range(2):
                    admin.install(state, unit, 24674, json.dumps(enroll).encode(),os.getegid())
                    admin.access(state, "grant", "phone")
                self.assertEqual(ready.call_count, 2)
                ready.assert_called_with(24674, b"cert")
                self.assertEqual(sum(call.args[0][0]=="systemd-creds" for call in run.call_args_list), 1)
            self.assertEqual((state/"startup.cred").read_bytes(), b"ciphertext")
            self.assertEqual((state/"startup.cred").stat().st_mode & 0o777, 0o600)
            self.assertEqual(state.stat().st_mode & 0o777, 0o710)
            self.assertEqual(admin.access(state, "status", None)["devices"], {"phone":"enabled"})
            snap = json.loads((state/"access.json").read_bytes())
            snap["assignments"].clear()
            admin.save(state/"access.json", snap)
            with self.assertRaisesRegex(ValueError, "inconsistent"):
                admin.access(state, "grant", "other")
            self.assertEqual(snap, json.loads((state/"access.json").read_bytes()))

    def test_capacity_and_permanent_revocation(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            keys = [sha256(bytes([i])).hexdigest() for i in range(16)]
            admin.save(state / "settings.json", {"keys": keys})
            admin.save(state / "access.json", dict(version=1, enabled=[], retired=[], assignments={}))
            for i, key in enumerate(keys):
                grant = admin.access(state, "grant", f"device-{i}")
                self.assertEqual(grant["key_id"], key)
                self.assertEqual(grant, admin.access(state, "grant", f"device-{i}"))
            with self.assertRaisesRegex(ValueError, "exhausted"):
                admin.access(state, "grant", "seventeenth")
            for _ in range(2):
                admin.access(state, "revoke", "device-0")
            for name, error in [("device-0", "revoked"), ("replacement", "exhausted")]:
                with self.assertRaisesRegex(ValueError, error):
                    admin.access(state, "grant", name)
            with self.assertRaisesRegex(ValueError, "unknown device"):
                admin.access(state, "revoke", "unknown")
            snap = json.loads((state / "access.json").read_bytes())
            self.assertEqual(snap["enabled"], keys[1:])
            self.assertEqual(snap["retired"], keys[:1])
            self.assertEqual(admin.access(state, "status", None)["devices"]["device-0"], "retired")


if __name__ == "__main__":
    unittest.main()
