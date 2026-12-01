import unittest


class TLSParserTests(unittest.TestCase):
    def test_not_tls(self):
        from tls_analyzer import parse_tls_client_hello
        self.assertIsNone(parse_tls_client_hello(b"hello"))

    def test_short_tls(self):
        from tls_analyzer import parse_tls_client_hello
        self.assertIsNone(parse_tls_client_hello(bytes([22, 3, 3, 0, 1, 0])))

    def test_client_hello_offered_versions(self):
        from tls_analyzer import parse_tls_client_hello

        version = b"\x03\x03"
        random = b"\x01" * 32
        session = b"\x00"
        ciphers = b"\x00\x02\x13\x01"
        compression = b"\x01\x00"
        supported_versions = b"\x04\x03\x04\x03\x03"
        extensions = b"\x00\x2b" + len(supported_versions).to_bytes(2, "big") + supported_versions
        body = version + random + session + ciphers + compression + len(extensions).to_bytes(2, "big") + extensions
        record = bytes([22, 3, 3]) + len(body + b"\x01" + len(body).to_bytes(3, "big")).to_bytes(2, "big") + b"\x01" + len(body).to_bytes(3, "big") + body

        result = parse_tls_client_hello(record)
        self.assertEqual(result["type"], "ClientHello")
        self.assertIn("TLS 1.3", result["versions"])
        self.assertIn("TLS 1.2", result["versions"])

    def test_server_hello_negotiated_tls13(self):
        from tls_analyzer import parse_tls_server_hello

        legacy_version = b"\x03\x03"
        random = b"\x02" * 32
        session = b"\x00"
        cipher = b"\x13\x01"
        compression = b"\x00"
        selected = b"\x03\x04"
        extension = b"\x00\x2b" + len(selected).to_bytes(2, "big") + selected
        body = legacy_version + random + session + cipher + compression + len(extension).to_bytes(2, "big") + extension
        handshake = b"\x02" + len(body).to_bytes(3, "big") + body
        record = bytes([22, 3, 3]) + len(handshake).to_bytes(2, "big") + handshake

        result = parse_tls_server_hello(record)
        self.assertEqual(result["type"], "ServerHello")
        self.assertEqual(result["legacy_version"], "TLS 1.2")
        self.assertEqual(result["version"], "TLS 1.3")


    def test_encrypted_extensions_alpn_selected(self):
        from tls_analyzer import parse_tls_encrypted_extensions

        alpn_value = b"h2"
        alpn_data = bytes([len(alpn_value)]) + alpn_value
        extension = (
            b"\x00\x10"
            + len(alpn_data).to_bytes(2, "big")
            + alpn_data
        )
        body = len(extension).to_bytes(2, "big") + extension
        handshake = b"\x08" + len(body).to_bytes(3, "big") + body
        record = bytes([22, 3, 3]) + len(handshake).to_bytes(2, "big") + handshake

        result = parse_tls_encrypted_extensions(record)
        self.assertEqual(result["type"], "EncryptedExtensions")
        self.assertEqual(result["alpn"], ["h2"])

    def test_server_hello_alpn_selected(self):
        from tls_analyzer import parse_tls_server_hello

        legacy_version = b"\x03\x03"
        random = b"\x03" * 32
        session = b"\x00"
        cipher = b"\x13\x01"
        compression = b"\x00"
        alpn_value = b"h2"
        alpn_extension_data = bytes([len(alpn_value)]) + alpn_value
        extension = b"\x00\x10" + len(alpn_extension_data).to_bytes(2, "big") + alpn_extension_data
        body = legacy_version + random + session + cipher + compression + len(extension).to_bytes(2, "big") + extension
        handshake = b"\x02" + len(body).to_bytes(3, "big") + body
        record = bytes([22, 3, 3]) + len(handshake).to_bytes(2, "big") + handshake

        result = parse_tls_server_hello(record)
        self.assertEqual(result["alpn"], ["h2"])

if __name__ == "__main__":
    unittest.main()


class TLSSnapshotTests(unittest.TestCase):
    def test_snapshot_exposes_tls13_alpn_observable_state(self):
        import state
        import tls_analyzer

        state.reset_runtime()
        with state.security_lock:
            state.security_tls13_alpn_unobservable = 2

        snapshot = tls_analyzer.get_snapshot()
        self.assertEqual(snapshot["tls13_alpn_unobservable"], 2)


