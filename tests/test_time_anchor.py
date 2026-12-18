#!/usr/bin/env python3
"""RFC 3161 path, tested against a throwaway local TSA built with openssl.

This proves the query, verification and fail-closed logic. It does not
prove that any particular public timestamp service works; the first live
run with a configured service is that test.
"""
import hashlib
import ssl
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (sets sys.path)
import time_anchor as ta

TS_CONF = """
[ tsa ]
default_tsa = tsa_config
[ tsa_config ]
dir = {d}
serial = $dir/serial
crypto_device = builtin
signer_cert = $dir/tsa.crt
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
"""


def sh(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


@unittest.skipIf(shutil.which("openssl") is None, "openssl missing")
class TimeAnchor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        d = cls.dir
        (d / "ext.cnf").write_text(
            "[v3_tsa]\nbasicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=critical,timeStamping\n")
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
           "-keyout", "ca.key", "-out", "ca.crt", "-days", "2",
           "-subj", "/CN=Witness Test Root", cwd=d)
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout",
           "tsa.key", "-out", "tsa.csr", "-subj", "/CN=Witness Test TSA",
           cwd=d)
        sh("openssl", "x509", "-req", "-in", "tsa.csr", "-CA", "ca.crt",
           "-CAkey", "ca.key", "-CAcreateserial", "-out", "tsa.crt",
           "-days", "2", "-extfile", "ext.cnf", "-extensions", "v3_tsa",
           cwd=d)
        (d / "serial").write_text("01\n")
        # OpenSSL config treats backslash as an escape, so a Windows path
        # must be written with forward slashes.
        (d / "ts.cnf").write_text(TS_CONF.format(d=d.as_posix()))

    def local_tsa(self, query: Path) -> bytes:
        reply = self.dir / "reply.tsr"
        sh("openssl", "ts", "-reply", "-config", str(self.dir / "ts.cnf"),
           "-queryfile", str(query), "-out", str(reply), cwd=self.dir)
        return reply.read_bytes()

    def anchor(self, receipt_bytes, tamper=False):
        out = Path(tempfile.mkdtemp())
        receipt = out / "witness-receipt.json"
        receipt.write_bytes(receipt_bytes)
        config = {"enabled": True, "url": "https://tsa.invalid/",
                  "ca_file": self.dir / "ca.crt"}
        test = self

        class LocalTSA:
            def __call__(self, request, timeout=None):
                query = out / "posted.tsq"
                query.write_bytes(request.data)
                if tamper:
                    other = out / "other.tsq"
                    sh("openssl", "ts", "-query", "-digest", "f" * 64,
                       "-sha256", "-cert", "-out", str(other), cwd=out)
                    query = other
                return helpers.FakeResponse(test.local_tsa(query))
        return ta.anchor(config, receipt, out, opener=LocalTSA()), out

    def test_verified_token_awards_strong_state(self):
        record, out = self.anchor(b'{"receipt":1}\n')
        self.assertEqual(record["status"], "VERIFIED", record)
        self.assertEqual(record["resulting_classification"],
                         "EXTERNAL_TIME_ANCHORED_STRONG")
        self.assertTrue((out / "witness-receipt.tsr").is_file())
        self.assertIsNotNone(record["gen_time"])

    def test_wrong_imprint_fails_closed(self):
        record, _ = self.anchor(b'{"receipt":2}\n', tamper=True)
        self.assertEqual(record["status"], "FAILED")
        self.assertFalse(record["strong_external_time_anchor"])
        self.assertIsNone(record["resulting_classification"])

    def test_not_configured_and_config_rules(self):
        out = Path(tempfile.mkdtemp())
        receipt = out / "r.json"
        receipt.write_text("{}\n")
        record = ta.anchor({"enabled": False}, receipt, out)
        self.assertEqual(record["status"], "NOT_CONFIGURED")
        shipped = ta.load_config(ta.ROOT / "config" / "tsa.json")
        self.assertIs(shipped["enabled"], True)
        self.assertEqual(shipped["url"], "http://timestamp.digicert.com")
        # Pin the trust root: changing it must be a deliberate, tested edit.
        pem = shipped["ca_file"].read_text(encoding="ascii")
        self.assertEqual(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest(),
                         "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988")
        bad = out / "bad.json"
        for cfg in ({"enabled": True, "url": "file:///etc/passwd",
                     "ca_file": "config/tsa.json"},
                    {"enabled": True, "url": "https://tsa.example/",
                     "ca_file": "../../etc/hosts"},
                    {"enabled": False, "surprise": 1}):
            bad.write_text(json.dumps(cfg))
            with self.assertRaises(ValueError):
                ta.load_config(bad)


if __name__ == "__main__":
    unittest.main()
