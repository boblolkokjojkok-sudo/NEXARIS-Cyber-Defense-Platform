import unittest
from tls_fingerprint import fingerprint

class TLSFingerprintTests(unittest.TestCase):
    def test_deterministic(self):
        hello={"version":"TLS 1.3","versions":["TLS 1.3"],"ciphers":["0x1301"],"alpn":["h2"]}
        self.assertEqual(fingerprint(hello), fingerprint(dict(hello)))
        self.assertTrue(fingerprint(hello).startswith("TMF-"))

if __name__ == "__main__": unittest.main()
