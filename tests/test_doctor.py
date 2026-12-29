"""Subprocess fixtures only. PATH contains no real host probes."""
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

DOCTOR = Path(__file__).resolve().parents[1] / "deploy/doctor"
FAKE = r'''
import os, sys, json, time
name = os.path.basename(sys.argv[0])
print("PRIVATE_SENTINEL", file=sys.stderr)
if name == "systemctl":
    assert sys.argv[1:] == ["--user", "is-active", "iphone-control.service"]
    print("active")
elif name == "ffmpeg":
    print("ffmpeg version PRIVATE_SENTINEL")
elif name == "tailscale":
    print(json.dumps(dict(BackendState=os.getenv("STATE", "Running"), Secret="PRIVATE_SENTINEL")))
elif sys.argv[1:] == ["--version"]:
    print("iphone-control 0.5.3")
else:
    assert sys.argv[1:] == ["mcp", "--local"]
    for method in ["initialize", "notifications/initialized", "tools/list"]:
        msg = json.loads(input())
        assert msg["method"] == method
        if "id" not in msg:
            continue
        if os.getenv("FAULT") == "hang":
            time.sleep(30)
        if os.getenv("FAULT") == "overflow":
            print("PRIVATE_SENTINEL"*100000, flush=True)
        result = (dict(protocolVersion="2025-11-25", capabilities=dict(tools={})) if msg["id"] == 1
                  else dict(tools=[dict(name="iphone_screenshot")]))
        print(json.dumps(dict(jsonrpc="2.0", id=msg["id"] if not os.getenv("FAULT") else True,
                              result=result)), flush=True)
'''


class Doctor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("systemctl", "iphone-control", "tailscale", "ffmpeg"):
            path = self.root / name
            path.write_text(f"#!{sys.executable}\n" + FAKE)
            path.chmod(0o700)
        self.file = self.root / "PRIVATE_SENTINEL"
        self.record = dict(private_key=b"a"*32, public_key=b"b"*32, peer_public_key=b"c"*32,
                           peer_identifier="PRIVATE_SENTINEL", identifier="PRIVATE_SENTINEL")
        self.file.write_bytes(plistlib.dumps(self.record))
        self.file.chmod(0o600)

    def check(self, mode="doctor", code=0, **kw):
        env = dict(PATH=str(self.root), ICTL_RP_PAIRING_FILE=str(self.file), **kw)
        r = subprocess.run([sys.executable, DOCTOR, mode], env=env, capture_output=True, timeout=9)
        self.assertNotIn(b"PRIVATE_SENTINEL", r.stdout + r.stderr)
        self.assertEqual(r.stderr, b"")
        self.assertEqual(r.returncode, code)
        return r.stdout

    def test_success_and_modes(self):
        self.assertEqual(self.check(), b"version 0.5.3\nffmpeg OK\ntailscale OK\npairing_pins OK\nservice OK\nmcp_stdio OK\n")
        self.assertEqual(self.check("status"), b"service OK\n")
        self.assertEqual(self.check("version"), b"version 0.5.3\n")
        self.assertEqual(self.check("healthcheck", 1, STATE="Stopped"), b"")

    def test_partial_and_unsafe_pairing(self):
        self.file.chmod(0o644)
        self.assertIn(b"pairing_pins FAIL", self.check(code=1))
        self.file.chmod(0o600)
        del self.record["peer_public_key"]
        self.file.write_bytes(plistlib.dumps(self.record))
        self.assertIn(b"pairing_pins FAIL", self.check(code=1))
        self.file.unlink()
        os.mkfifo(self.file)
        self.assertIn(b"pairing_pins FAIL", self.check(code=1))

    def test_failures_are_bounded(self):
        for fault in ("bad_id", "overflow", "hang"):
            self.assertIn(b"mcp_stdio FAIL", self.check(code=1, FAULT=fault))
        (self.root / "tailscale").unlink()
        self.assertIn(b"tailscale FAIL", self.check(code=1))


if __name__ == "__main__":
    unittest.main()
