"""Deterministic fingerprint of observed TLS ClientHello metadata.
It is intentionally named metadata fingerprint, not a claim of JA3/JA4 compatibility.
"""
from hashlib import sha256

def fingerprint(client_hello):
    if not client_hello:
        return None
    parts=[
        str(client_hello.get("version") or "UNKNOWN"),
        ",".join(str(x) for x in client_hello.get("versions",[])),
        ",".join(str(x) for x in client_hello.get("ciphers",[])),
        ",".join(str(x) for x in client_hello.get("alpn",[])),
        ",".join(str(x) for x in client_hello.get("extension_types",[])),
        ",".join(str(x) for x in client_hello.get("supported_groups",[])),
        ",".join(str(x) for x in client_hello.get("ec_point_formats",[])),
    ]
    return "TMF-" + sha256("|".join(parts).encode("utf-8",errors="replace")).hexdigest()[:20]


def profile(client_hello):
    """Return observed TLS ClientHello metadata suitable for comparison."""
    if not client_hello: return {}
    return {k: client_hello.get(k) for k in ("version","versions","ciphers","alpn","extension_types","supported_groups","ec_point_formats","sni") if k in client_hello}
