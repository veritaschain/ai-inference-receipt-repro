#!/usr/bin/env python3
"""Independent verifier for draft-wick-ai-inference-receipt-02.

Imports nothing from the producer. Re-implements from the draft text:
  * canonical JSON (Section 4) and the absent/null rule (Section 4.1)
  * tagged hash (Section 2.2), text normalisation (Section 7.2.2)
  * format v2 log parsing and CHAIN recomputation (Section 5)
  * r6-draft receipt field validation (Section 7.4 / 7.2)
  * strict Ed25519 checks (Section 7.5.1) + signature verification (7.5)
  * L1 (Section 10.1), the chain check (Section 10.2), disclosure
    (Section 10.3), log-to-log comparison (Section 10.5)
  * the transparency gate of Section 10.8: a passing chain check is NOT
    an L2 pass unless a transparency registration was checked.
"""

import base64
import hashlib
import json
import re
import struct
import unicodedata

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

HEX64 = re.compile(r"^[0-9a-f]{64}$")
L_ORDER = 2**252 + 27742317777372353535851937790883648493
P_FIELD = 2**255 - 19
D_CONST = (-121665 * pow(121666, P_FIELD - 2, P_FIELD)) % P_FIELD


# --- canonical JSON (Section 4) -------------------------------------------

def canonical_json(obj) -> bytes:
    if obj is None:
        return b"null"
    if obj is True:
        return b"true"
    if obj is False:
        return b"false"
    if isinstance(obj, int):
        return str(obj).encode()
    if isinstance(obj, float):
        raise ValueError("float in canonical JSON")
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
    if isinstance(obj, list):
        return b"[" + b",".join(canonical_json(x) for x in obj) + b"]"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return b"{" + b",".join(
            json.dumps(k, ensure_ascii=False, separators=(",", ":")).encode()
            + b":" + canonical_json(v) for k, v in items) + b"}"
    raise TypeError(type(obj))


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def tagged_hash(tag: str, *parts: bytes) -> str:
    h = hashlib.sha256()
    h.update(b"idemcore/" + tag.encode() + b"/r1" + b"\x00")
    for p in parts:
        h.update(struct.pack("<Q", len(p)))
        h.update(p)
    return h.hexdigest()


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


# --- strict Ed25519 (Section 7.5.1) ----------------------------------------

def _decode_point(enc: bytes):
    """Return (x, y) if enc is a canonical on-curve encoding, else None."""
    if len(enc) != 32:
        return None
    y = int.from_bytes(enc, "little") & (2**255 - 1)
    sign = enc[31] >> 7
    if y >= P_FIELD:
        return None  # non-canonical y
    yy = y * y % P_FIELD
    xx = (yy - 1) * pow(D_CONST * yy + 1, P_FIELD - 2, P_FIELD) % P_FIELD
    if xx == 0:
        if sign == 1:
            return None  # x = 0 with sign bit set: non-canonical
        return (0, y)
    if pow(xx, (P_FIELD - 1) // 2, P_FIELD) != 1:
        return None  # no square root: not on the curve
    x = pow(xx, (P_FIELD + 3) // 8, P_FIELD)
    if x * x % P_FIELD != xx:
        x = x * pow(2, (P_FIELD - 1) // 4, P_FIELD) % P_FIELD
    if x * x % P_FIELD != xx:
        return None
    if (x & 1) != sign:
        x = P_FIELD - x
    return (x, y)


def _point_add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    t = D_CONST * x1 * x2 * y1 * y2 % P_FIELD
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, P_FIELD - 2, P_FIELD) % P_FIELD
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, P_FIELD - 2, P_FIELD) % P_FIELD
    return (x3, y3)


def _mul8_is_identity(pt) -> bool:
    acc = pt
    for _ in range(3):
        acc = _point_add(acc, acc)
    return acc == (0, 1)


def strict_ed25519_check(pub: bytes, sig: bytes):
    """Returns None if the strict checks pass, else an error code string."""
    if len(pub) != 32 or len(sig) != 64:
        return "E_STRICT_LENGTH"
    s_val = int.from_bytes(sig[32:], "little")
    if s_val >= L_ORDER:
        return "E_STRICT_S"
    a_pt = _decode_point(pub)
    if a_pt is None:
        return "E_STRICT_KEY_ENCODING"
    r_pt = _decode_point(sig[:32])
    if r_pt is None:
        return "E_STRICT_R_ENCODING"
    if _mul8_is_identity(a_pt) or _mul8_is_identity(r_pt):
        return "E_STRICT_SMALL_ORDER"
    return None


def ed25519_verify(pub: bytes, sig: bytes, payload: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, payload)
        return True
    except (InvalidSignature, ValueError):
        return False


# --- format v2 log (Section 5) ----------------------------------------------

class LogError(Exception):
    pass


def parse_log(text: str):
    """Returns (positions, chain_value) where positions is a list of
    (pi, j, h, hc) in file order. Raises LogError on a format violation."""
    if "\r" in text or not text.endswith("\n"):
        raise LogError("log must be LF-only and end with LF")
    lines = text.split("\n")[:-1]
    positions = []
    seen = set()
    chain = None
    seen_format = False
    for line in lines:
        if line == "":
            raise LogError("empty line")
        if line.startswith("#"):
            continue
        if line.startswith("FORMAT"):
            if line != "FORMAT idemcore-log/v2" or seen_format or positions:
                raise LogError("bad FORMAT line")
            seen_format = True
            continue
        if line.startswith("CHAIN"):
            parts = line.split(" ")
            if len(parts) != 2 or not HEX64.match(parts[1]) or chain is not None:
                raise LogError("bad CHAIN line")
            chain = parts[1]
            continue
        if line[0].isdigit():
            if not seen_format:
                raise LogError("position line before FORMAT")
            parts = line.split(" ")
            if len(parts) != 4:
                raise LogError("position line must have 4 fields")
            pi_s, j_s, h, hc = parts
            if (pi_s != str(int(pi_s)) or j_s != str(int(j_s))
                    or not HEX64.match(h) or not HEX64.match(hc)):
                raise LogError("position line not in canonical form")
            key = (int(pi_s), int(j_s))
            if key in seen:
                raise LogError("duplicate position")
            seen.add(key)
            positions.append((int(pi_s), int(j_s), h, hc))
            continue
        if not seen_format:
            raise LogError("reserved line before FORMAT")
        # reserved line after FORMAT: ignored (Section 5.1 rule 7)
    if not seen_format or chain is None or not positions:
        raise LogError("missing FORMAT, CHAIN or positions")
    return positions, chain


def recompute_chain(positions) -> str:
    body = b"idemcore-log/v2\n" + b"".join(
        f"{pi} {j} {h} {hc}\n".encode() for (pi, j, h, hc) in positions)
    return hashlib.sha256(body).hexdigest()


# --- receipt validation + L1 (Sections 7.4, 10.1) ---------------------------

R6_REQUIRED = {
    "receipt_version", "receipt_id", "issued_at", "tenant_id", "model_id",
    "weights_hash", "engine_version", "engine_build", "privacy",
    "prompt_hash", "params_hash", "variant", "decoding", "prompt_tokens",
    "output_tokens", "output_token_hash", "log_format", "log_chain",
    "log_ref", "key_id", "signature",
}
R6_OPTIONAL = {"finish_reason", "request_id", "output_text_hash", "attachments"}
R6_HEX64 = {"weights_hash", "prompt_hash", "params_hash",
            "output_token_hash", "output_text_hash", "log_chain"}


def validate_r6(receipt: dict):
    errors = []
    keys = set(receipt)
    for f in R6_REQUIRED - keys:
        errors.append(f"missing field {f}")
    for f in keys - R6_REQUIRED - R6_OPTIONAL:
        errors.append(f"unknown field {f}")
    for f in R6_OPTIONAL & keys:
        if receipt[f] is None:
            errors.append(f"null optional field {f} (Section 4.1)")
    if errors:
        return errors
    if receipt["receipt_version"] != "r6-draft":
        errors.append("receipt_version is not r6-draft")
    if receipt["log_format"] != "idemcore-log/v2":
        errors.append("log_format is not idemcore-log/v2")
    for f in R6_HEX64 & keys:
        if not (isinstance(receipt[f], str) and HEX64.match(receipt[f])):
            errors.append(f"{f} is not hex64")
    for f in ("prompt_tokens", "output_tokens", "variant"):
        v = receipt[f]
        if not isinstance(v, int) or isinstance(v, bool):
            errors.append(f"{f} is not an integer")
    if isinstance(receipt.get("prompt_tokens"), int) and receipt["prompt_tokens"] < 1:
        errors.append("prompt_tokens < 1")
    if isinstance(receipt.get("output_tokens"), int) and receipt["output_tokens"] < 0:
        errors.append("output_tokens < 0")
    if receipt.get("privacy") not in ("hash_only", "full"):
        errors.append("privacy invalid")
    sig = receipt.get("signature")
    if not (isinstance(sig, str) and len(sig) == 86):
        errors.append("signature is not 86-char base64url")
    return errors


def find_key(keyset: dict, key_id: str):
    for k in keyset.get("keys", []):
        if k.get("kid") == key_id:
            raw = b64d(k["x"])
            expect = "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]
            if expect != k["kid"]:
                return None, "kid does not match key bytes"
            return raw, None
    return None, f"unknown key_id {key_id}"


def verify_l1(receipt: dict, keyset: dict):
    """Returns (ok, errors). Section 10.1 steps 1-3."""
    errors = validate_r6(receipt)
    if errors:
        return False, errors
    pub, err = find_key(keyset, receipt["key_id"])
    if err:
        return False, [err]
    try:
        sig = b64d(receipt["signature"])
    except Exception:
        return False, ["signature does not decode"]
    if len(sig) != 64:
        return False, ["signature is not 64 bytes"]
    strict = strict_ed25519_check(pub, sig)
    if strict:
        return False, [strict]
    body = {k: v for k, v in receipt.items() if k != "signature"}
    payload = b"idemcore-receipt/r1\n" + canonical_json(body)
    if not ed25519_verify(pub, sig, payload):
        return False, ["signature does not verify"]
    return True, []


def signing_payload_digest(receipt: dict) -> str:
    body = {k: v for k, v in receipt.items() if k != "signature"}
    return hashlib.sha256(b"idemcore-receipt/r1\n" + canonical_json(body)).hexdigest()


# --- chain check (Section 10.2) ----------------------------------------------

def verify_chain(receipt: dict, log_text: str):
    """Returns (ok, errors, positions_count). This is the Section 10.2 chain
    check alone; whether it may be REPORTED as L2 is decided by
    assess_level() under Section 10.8."""
    try:
        positions, chain_value = parse_log(log_text)
    except LogError as e:
        return False, [f"log invalid: {e}"], 0
    errors = []
    recomputed = recompute_chain(positions)
    if recomputed != chain_value:
        errors.append("CHAIN mismatch (log CHAIN line != recomputed chain)")
    if chain_value != receipt["log_chain"]:
        errors.append("log_chain mismatch (receipt log_chain != log CHAIN)")
    expect = receipt["prompt_tokens"] + receipt["output_tokens"]
    if len(positions) != expect:
        errors.append(f"positions {len(positions)} != prompt+output {expect}")
    return not errors, errors, len(positions)


# --- disclosure (Section 10.3) ------------------------------------------------

def verify_disclosure(receipt: dict, disclosure: dict):
    errors = []
    checked = []
    if receipt["privacy"] == "hash_only":
        if not disclosure or "salt" not in disclosure:
            return False, ["hash_only disclosure needs the salt"], []
        salt = b64d(disclosure["salt"])
    else:
        salt = b""
    if disclosure and "messages" in disclosure:
        got = tagged_hash("prompt", salt, canonical_json(disclosure["messages"]))
        if got != receipt["prompt_hash"]:
            errors.append("prompt_hash does not match")
        checked.append("prompt_hash")
    if disclosure and "output_token_ids" in disclosure:
        ids = b"".join(struct.pack("<I", t) for t in disclosure["output_token_ids"])
        got = tagged_hash("tokens", salt, ids)
        if got != receipt["output_token_hash"]:
            errors.append("output_token_hash does not match")
        checked.append("output_token_hash")
    if disclosure and "output_text" in disclosure:
        if "output_text_hash" not in receipt:
            errors.append("receipt has no output_text_hash")
        else:
            got = tagged_hash("text", salt,
                              normalize(disclosure["output_text"]).encode())
            if got != receipt["output_text_hash"]:
                errors.append("output_text_hash does not match")
            checked.append("output_text_hash")
    return not errors, errors, checked


# --- level assessment (Section 10.8) -------------------------------------------

def assess_level(chain_ok: bool, transparency_checked: bool):
    """Section 10.8: L2 and above REQUIRE a checked transparency
    registration. Returns (label, is_l2_pass)."""
    if chain_ok and transparency_checked:
        return "L2", True
    if chain_ok:
        return "chain check (Section 10.2) only -- NOT an L2 pass", False
    return "chain check failed", False


# --- log-to-log comparison (Section 10.5) ---------------------------------------

def compare_logs(ref_text: str, cand_text: str):
    try:
        ref, ref_chain = parse_log(ref_text)
        cand, cand_chain = parse_log(cand_text)
    except LogError as e:
        return "INVALID", str(e)
    if recompute_chain(ref) != ref_chain or recompute_chain(cand) != cand_chain:
        return "INVALID", "a CHAIN does not recompute"
    ref_keys = [(p, j) for (p, j, _, _) in ref]
    cand_keys = [(p, j) for (p, j, _, _) in cand]
    ref_map = {(p, j): (h, hc) for (p, j, h, hc) in ref}
    cand_map = {(p, j): (h, hc) for (p, j, h, hc) in cand}
    shared = [k for k in ref_keys if k in cand_map]
    for k in shared:
        if ref_map[k] != cand_map[k]:
            which = []
            if ref_map[k][0] != cand_map[k][0]:
                which.append("h")
            if ref_map[k][1] != cand_map[k][1]:
                which.append("hc")
            return "MISMATCH", f"first divergence at {k}: {','.join(which)} differ"
    if ref_keys == cand_keys and len(ref) == len(cand):
        return "MATCH", "exact"
    return "MATCH (subset)", f"{len(shared)} shared positions agree"
