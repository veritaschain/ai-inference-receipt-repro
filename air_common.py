"""Producer-side helpers for the ai-inference-receipt reproduction.

Implements, from draft-wick-ai-inference-receipt-02:
  * canonical JSON (Section 4)
  * the tagged hash H(tag, ...) (Section 2.2)
  * text normalisation (Section 7.2.2)
  * format v2 hash log construction and CHAIN (Sections 5.1-5.2)
  * receipt signing (Section 7.5)

All keys and salts here are deterministic, throwaway TEST values derived
from fixed dummy strings. They are not real credentials.
"""

import base64
import hashlib
import json
import re
import struct
import unicodedata

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

# ---------------------------------------------------------------------------
# canonical JSON (Section 4)


def canonical_json(obj) -> bytes:
    """Canonical JSON: keys sorted (UTF-16 code unit order; for BMP keys this
    equals code point order), no whitespace, UTF-8 with non-ASCII literal,
    whole numbers only. `None` is serialised as `null` ONLY so the producer
    can build the Section 4.1 negative artefact; valid receipts never
    contain null optional fields."""
    if obj is None:
        return b"null"
    if obj is True:
        return b"true"
    if obj is False:
        return b"false"
    if isinstance(obj, int):
        if not (-(2**53 - 1) <= obj <= 2**53 - 1):
            raise ValueError("integer out of safe range")
        return str(obj).encode()
    if isinstance(obj, float):
        raise ValueError("floating point not allowed in canonical JSON")
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if isinstance(obj, list):
        return b"[" + b",".join(canonical_json(x) for x in obj) + b"]"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return b"{" + b",".join(
            json.dumps(k, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            + b":" + canonical_json(v) for k, v in items) + b"}"
    raise TypeError(type(obj))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------------------------------------------------------------------------
# tagged hash (Section 2.2)


def tagged_hash(tag: str, *parts: bytes) -> str:
    h = hashlib.sha256()
    h.update(b"idemcore/" + tag.encode() + b"/r1" + b"\x00")
    for p in parts:
        h.update(struct.pack("<Q", len(p)))
        h.update(p)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# text normalisation (Section 7.2.2)

_WS = (" \t\n\v\f\r\u0085\u00a0\u1680"
       + "".join(chr(c) for c in range(0x2000, 0x200B))
       + "\u2028\u2029\u202f\u205f\u3000\ufeff")
_WS_RUN = re.compile("[" + re.escape(_WS) + "]+")


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFC", text)
    t = _WS_RUN.sub(" ", t)
    if t.startswith(" "):
        t = t[1:]
    if t.endswith(" "):
        t = t[:-1]
    return t


# ---------------------------------------------------------------------------
# deterministic throwaway test key (NOT a real credential)

_SEED = hashlib.sha256(b"test-only-dummy-seed/ai-inference-receipt-repro").digest()
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(_SEED)
PUBLIC_KEY_BYTES = PRIVATE_KEY.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw)
KEY_ID = "ed25519:" + hashlib.sha256(PUBLIC_KEY_BYTES).hexdigest()[:16]


def keyset() -> dict:
    return {"keys": [{"kty": "OKP", "crv": "Ed25519",
                      "x": b64url(PUBLIC_KEY_BYTES), "kid": KEY_ID}]}


def sign_receipt(receipt_without_signature: dict) -> str:
    payload = b"idemcore-receipt/r1\n" + canonical_json(receipt_without_signature)
    return b64url(PRIVATE_KEY.sign(payload))


# ---------------------------------------------------------------------------
# format v2 hash log (Sections 5.1-5.2)


def build_log(positions) -> str:
    """positions: list of (pi, j, h_hex, hc_hex). Returns the log text."""
    lines = ["FORMAT idemcore-log/v2"]
    pos_lines = [f"{pi} {j} {h} {hc}" for (pi, j, h, hc) in positions]
    lines.extend(pos_lines)
    body = b"idemcore-log/v2\n" + b"".join((l + "\n").encode() for l in pos_lines)
    chain = hashlib.sha256(body).hexdigest()
    lines.append(f"CHAIN {chain}")
    return "\n".join(lines) + "\n"


def sim_positions(n_prompt=6, n_output=3):
    """Simulated engine: deterministic per-position digests. The draft does
    not define how an engine serialises its output (Section 5.4); this local
    serialisation is documented here: h = SHA-256 of the ASCII bytes
    'sim-output-<pi>-<j>', hc = SHA-256 of 'sim-choice-<pi>-<j>' for output
    positions, and the SHA-256 of the empty string elsewhere."""
    positions = []
    total = n_prompt + n_output
    for idx in range(total):
        pi, j = 0, idx
        h = hashlib.sha256(f"sim-output-{pi}-{j}".encode()).hexdigest()
        if idx >= n_prompt:
            hc = hashlib.sha256(f"sim-choice-{pi}-{j}".encode()).hexdigest()
        else:
            hc = EMPTY_SHA256
        positions.append((pi, j, h, hc))
    return positions
