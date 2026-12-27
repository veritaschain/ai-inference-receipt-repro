#!/usr/bin/env python3
"""Reproduction scenarios for draft-wick-ai-inference-receipt-02.

Draft vectors (taken verbatim from the draft text):
  V1  Section 5.5 format v2 example log: recomputed CHAIN must equal the
      published CHAIN f4ce37fd...8a6c.
  V2  Section 7.7 example r6-draft receipt: signing payload digest must
      equal Appendix D.1 (bcfaa631...87b6) and L1 must pass with the
      throwaway test key whose public JWK is printed in Section 7.7.
  V3  Appendix D.2 disclosure vector: prompt / token / text commitments
      recomputed from the published salt, messages, token ids and text
      must equal the receipt's fields; signing payload digest must equal
      Appendix D.1 (27712f6d...8f6). (The disclosure receipt's public key
      is not printed in the draft, so its L1 is not checked here.)

Locally produced artefacts (producer.py, throwaway test key):
  S1  Normal: L1 pass, chain check pass, disclosure pass, log compare
      MATCH; level assessment without transparency = chain check only.
  S2  Receipt field tampered after signing -> L1 FAIL (signature).
  S3a Log line tampered, CHAIN line left stale -> chain check FAIL
      (CHAIN mismatch).
  S3b Log line tampered and CHAIN recomputed by the operator -> the log
      is internally consistent, but chain check FAIL (log_chain mismatch
      against the signed receipt).
  S4  Log with one position dropped (count 8 != 6+3) -> chain check FAIL
      (positions).
  S5  Strict Ed25519: signature with S replaced by S+L -> FAIL
      E_STRICT_S; identity (small-order) public key with the zero
      signature -> FAIL E_STRICT_SMALL_ORDER (Section 7.5.1).
  S6  Level gate (Section 10.8): chain check passes; with no checked
      transparency registration the result is NOT an L2 pass; with a
      checked (mock, local-only) registration record it is L2.
  S7  Optional field present with value null, validly signed -> receipt
      rejected under Section 4.1 even though the signature is over the
      exact transmitted body.
  S8  Disclosure negatives: wrong messages -> prompt_hash mismatch;
      hash_only disclosure without the salt -> FAIL.
  S9  Log-to-log comparison (Section 10.5): subset log -> MATCH
      (subset); one digest changed -> MISMATCH at the first divergent
      position.
"""

import base64
import copy
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import producer
import verifier
from air_common import sign_receipt

SAMPLES = producer.SAMPLES


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def show(title, ok, errors):
    print(f"{title}: {'PASS' if ok else 'FAIL'}"
          + ("" if not errors else " -- " + "; ".join(errors)))


# ---------------------------------------------------------------------------
# Draft vectors, verbatim from the draft text

DRAFT_V2_LOG = """# format v2 example (synthetic test vector, not a model run)
FORMAT idemcore-log/v2
0 0 b0638a6a9651251359e3a8b26d791f99a6060bca99d3b57b3b8addaa270dc289 6df44e1ea059cde86c72321cea6297181717299fad590771e8c37cda4801cfe3
0 1 e6eb7e632b39881df3863a54bf1e5eea1ffebdf8029f5c6b92c1464d2eecfe1a e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
0 2 6983f9e3758d5412ed109d77601a05afe6bb5206c03c37c5a6a6682bea3f9bda 0507283a6f844473be440702fdfe102057216cc534c2826c7afa54be4422ff0f
0 3 4a98a7219c96e5a74a4918d7bb32c053a09f5fda762505bc8cfef35d116e1267 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
1 0 6394439641fed734c9c27afd13f4229e290c5d6518b4a0495e464cdfb988e6ce 8f514a4a6e9549988175db3df030235c8b2966fa3359c1b4c06575576df4ffe9
1 1 51ffc9f2f5abbc96e4f29dc97c0e13fedeede35f62af0d11d620fe4d9ed6ba24 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
1 2 3e97f67ff4d6fd0fdad55363a48565e85380e1a860df953036c16d157bae9a1d f2d81aeec1202e98561520fe4b9dc9ba68bd01c5e6c84c23cc31abeee04b6a3c
1 3 61e0589e90e66256eaf8657071a5aff51b0c1492b0b0569a83af78d3f39397c8 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
CHAIN f4ce37fdf9cbcb300331d0c8e04cca6586276e0365156d009f6d89ef342c8a6c
"""

DRAFT_R6_RECEIPT = {
    "receipt_version": "r6-draft",
    "receipt_id": "rcpt_000000000000000000000006",
    "issued_at": "2026-12-04T10:44:30.755Z",
    "tenant_id": "00000000-0000-4000-8000-000000000000",
    "model_id": "example-model",
    "weights_hash": "64b91ca7fe644b145a842e1006d9709c2178300072b068ca382399e95536e646",
    "engine_version": "example-engine-1",
    "engine_build": "151cb9e20e83955d57791e8ed372897bddf30dfa63c417b835f28cd125f75449",
    "privacy": "hash_only",
    "prompt_hash": "ef4a78433553aa862601516951d61c284901567e20b7d67f8c2ddaa824766753",
    "params_hash": "c3ddb002a082f7c3e84e6689663351263cdee8d5c93207d489b104c5d90f3418",
    "variant": 0,
    "decoding": "greedy",
    "prompt_tokens": 6,
    "output_tokens": 3,
    "output_token_hash": "fffa37fad50cef1efd3fe41b2d44c5455f2b2f0d9e6fe6e2e802ebb70215d1f0",
    "log_format": "idemcore-log/v2",
    "log_chain": "2d21fae43594ccf3641c4b404e099c06555d015eb06cc77c6455147929a08f1a",
    "log_ref": "idemcore://logs/rcpt_000000000000000000000000",
    "output_text_hash": "d2eea3e2b1bd3864bc3a38b80d14961f0e33e0996f4f0d4587f87ec5b914dd6f",
    "finish_reason": "stop",
    "key_id": "ed25519:688ac2a5d02d30a6",
    "signature": "NhH9iCOme_XvoBU0vg7BWeQ8ZnudYBZmVP5ndQzJVYy_MpDgVVE1AxjSj5HRrsrGhP1A9SNlKcz0GKR52t19BQ",
}

DRAFT_R6_KEYSET = {"keys": [{
    "kty": "OKP", "crv": "Ed25519",
    "x": "gNelZzgRpesnLQjPzNixNuDHmMSdO4dJ1-ST8Ks1i7g",
    "kid": "ed25519:688ac2a5d02d30a6",
}]}

DRAFT_DISCLOSURE_RECEIPT = {
    "receipt_version": "r6-draft",
    "receipt_id": "rcpt_000000000000000000000009",
    "issued_at": "2026-12-04T10:44:30.755Z",
    "tenant_id": "00000000-0000-4000-8000-000000000000",
    "model_id": "example-model",
    "weights_hash": "64b91ca7fe644b145a842e1006d9709c2178300072b068ca382399e95536e646",
    "engine_version": "example-engine-1",
    "engine_build": "151cb9e20e83955d57791e8ed372897bddf30dfa63c417b835f28cd125f75449",
    "privacy": "hash_only",
    "prompt_hash": "ad6473a8f23e611ca5a2c99171d93cb28624dc5ad9ee5917e53167c5b597449e",
    "params_hash": "c3ddb002a082f7c3e84e6689663351263cdee8d5c93207d489b104c5d90f3418",
    "variant": 0,
    "decoding": "greedy",
    "prompt_tokens": 6,
    "output_tokens": 3,
    "output_token_hash": "63c86c7d7d0093d33a85acfdd7cff8b605febbf73d6dd7207e8794f8c7f3daf0",
    "log_format": "idemcore-log/v2",
    "log_chain": "2d21fae43594ccf3641c4b404e099c06555d015eb06cc77c6455147929a08f1a",
    "log_ref": "idemcore://logs/rcpt_000000000000000000000009",
    "output_text_hash": "1a5ab2425e1ace9b61172fe25471d6866b67a9b504da809a8eb3e392cd0eadf2",
    "finish_reason": "stop",
    "key_id": "ed25519:9cf87eab420cdd66",
    "signature": "t9gN1cAKV5R07AgU7S4uD2-71UXFnL8qnmvWCtracWYbxjDuGpKxzQ6gon-vJusicxCXa-dbG0g0rNiW0dvaCQ",
}

DRAFT_DISCLOSURE = {
    "salt": "yQbsnNPNKGGZIAt0FNvXE9KQJzBM2Q_qeba0SrceD68",
    "messages": [{"role": "user",
                  "content": "Example question for the disclosure test vector."}],
    "output_token_ids": [101, 2023, 7],
    "output_text": "  Example\u00a0answer   text. ",
}


def main():
    os.makedirs(SAMPLES, exist_ok=True)
    producer.main()
    with open(os.path.join(SAMPLES, "draft-v2-example.log"), "w") as f:
        f.write(DRAFT_V2_LOG)
    with open(os.path.join(SAMPLES, "draft-r6-example-receipt.json"), "w") as f:
        json.dump(DRAFT_R6_RECEIPT, f, indent=1, sort_keys=True)
        f.write("\n")
    with open(os.path.join(SAMPLES, "draft-disclosure-receipt.json"), "w") as f:
        json.dump(DRAFT_DISCLOSURE_RECEIPT, f, indent=1, sort_keys=True)
        f.write("\n")

    with open(os.path.join(SAMPLES, "honest.log")) as f:
        log_text = f.read()
    with open(os.path.join(SAMPLES, "honest-receipt.json")) as f:
        receipt = json.load(f)
    with open(os.path.join(SAMPLES, "keyset.json")) as f:
        keyset = json.load(f)
    with open(os.path.join(SAMPLES, "disclosure.json")) as f:
        disclosure = json.load(f)

    print("\n=== V1 draft Section 5.5 v2 log vector ===")
    positions, chain_value = verifier.parse_log(DRAFT_V2_LOG)
    recomputed = verifier.recompute_chain(positions)
    print(f"positions: {len(positions)}")
    print(f"CHAIN in file: {chain_value}")
    print(f"recomputed:    {recomputed}")
    show("V1 CHAIN matches published value",
         recomputed == chain_value ==
         "f4ce37fdf9cbcb300331d0c8e04cca6586276e0365156d009f6d89ef342c8a6c", [])

    print("\n=== V2 draft Section 7.7 r6-draft example receipt ===")
    digest = verifier.signing_payload_digest(DRAFT_R6_RECEIPT)
    print(f"signing payload digest: {digest}")
    show("V2 digest matches Appendix D.1",
         digest == "bcfaa631b17d59ec4cc700e8486d398ed9f352ffd0ea37e7ef98e08a69be87b6", [])
    ok, errors = verifier.verify_l1(DRAFT_R6_RECEIPT, DRAFT_R6_KEYSET)
    show("V2 L1 with the published test key", ok, errors)

    print("\n=== V3 draft Appendix D.2 disclosure vector ===")
    digest = verifier.signing_payload_digest(DRAFT_DISCLOSURE_RECEIPT)
    print(f"signing payload digest: {digest}")
    show("V3 digest matches Appendix D.1",
         digest == "27712f6d34d6604167096e95cd4345a4bcb10dff3644f5f5743429d3e2dc78f6", [])
    ok, errors, checked = verifier.verify_disclosure(
        DRAFT_DISCLOSURE_RECEIPT, DRAFT_DISCLOSURE)
    print(f"checked: {checked}")
    show("V3 disclosure commitments recompute", ok, errors)
    print("note: the disclosure receipt's public key is not printed in the "
          "draft, so its L1 is not checked here")

    print("\n=== S1 normal (local artefacts) ===")
    ok, errors = verifier.verify_l1(receipt, keyset)
    show("S1 L1", ok, errors)
    ok, errors, n = verifier.verify_chain(receipt, log_text)
    print(f"positions: {n}")
    show("S1 chain check (Section 10.2)", ok, errors)
    label, is_l2 = verifier.assess_level(ok, transparency_checked=False)
    print(f"S1 level without transparency check: {label} (L2 pass: {is_l2})")
    ok, errors, checked = verifier.verify_disclosure(receipt, disclosure)
    print(f"checked: {checked}")
    show("S1 disclosure", ok, errors)
    result, detail = verifier.compare_logs(log_text, log_text)
    print(f"S1 log-to-log vs itself: {result} ({detail})")

    print("\n=== S2 receipt tampered after signing ===")
    tampered = copy.deepcopy(receipt)
    tampered["output_tokens"] = 4
    ok, errors = verifier.verify_l1(tampered, keyset)
    show("S2 L1 (expected FAIL)", ok, errors)

    print("\n=== S3a log line tampered, CHAIN line stale ===")
    lines = log_text.splitlines(keepends=True)
    for i, l in enumerate(lines):
        if l.startswith("0 0 "):
            parts = l.split(" ")
            parts[2] = ("0" if parts[2][0] != "0" else "1") + parts[2][1:]
            lines[i] = " ".join(parts)
            break
    ok, errors, _ = verifier.verify_chain(receipt, "".join(lines))
    show("S3a chain check (expected FAIL)", ok, errors)

    print("\n=== S3b log line tampered, CHAIN recomputed by operator ===")
    positions, _ = verifier.parse_log("".join(lines))
    body = b"idemcore-log/v2\n" + b"".join(
        f"{pi} {j} {h} {hc}\n".encode() for (pi, j, h, hc) in positions)
    new_chain = hashlib.sha256(body).hexdigest()
    rechained = "".join(lines).rsplit("CHAIN ", 1)[0] + f"CHAIN {new_chain}\n"
    ok, errors, _ = verifier.verify_chain(receipt, rechained)
    show("S3b chain check (expected FAIL)", ok, errors)

    print("\n=== S4 one position dropped ===")
    positions, _ = verifier.parse_log(log_text)
    dropped = positions[:-1]
    body = b"idemcore-log/v2\n" + b"".join(
        f"{pi} {j} {h} {hc}\n".encode() for (pi, j, h, hc) in dropped)
    chain = hashlib.sha256(body).hexdigest()
    short_log = ("FORMAT idemcore-log/v2\n" + "".join(
        f"{pi} {j} {h} {hc}\n" for (pi, j, h, hc) in dropped)
        + f"CHAIN {chain}\n")
    # keep the receipt's log_chain so only the count check can fire on the
    # log itself; use a receipt clone whose log_chain is the short chain to
    # isolate the position-count check
    clone = copy.deepcopy(receipt)
    body_receipt = {k: v for k, v in clone.items() if k != "signature"}
    body_receipt["log_chain"] = chain
    clone = dict(body_receipt)
    clone["signature"] = sign_receipt(body_receipt)
    ok, errors, n = verifier.verify_chain(clone, short_log)
    print(f"positions: {n}")
    show("S4 chain check (expected FAIL on count)", ok, errors)

    print("\n=== S5 strict Ed25519 (Section 7.5.1) ===")
    sig = b64d(receipt["signature"])
    s_val = int.from_bytes(sig[32:], "little")
    bad_sig = sig[:32] + (s_val + verifier.L_ORDER).to_bytes(32, "little")
    tampered = copy.deepcopy(receipt)
    tampered["signature"] = b64e(bad_sig)
    ok, errors = verifier.verify_l1(tampered, keyset)
    show("S5a L1 with S+L signature (expected FAIL)", ok, errors)
    identity_pub = bytes([1] + [0] * 31)
    identity_kid = "ed25519:" + hashlib.sha256(identity_pub).hexdigest()[:16]
    bad_keyset = {"keys": [{"kty": "OKP", "crv": "Ed25519",
                            "x": b64e(identity_pub), "kid": identity_kid}]}
    tampered = copy.deepcopy(receipt)
    tampered["key_id"] = identity_kid
    tampered["signature"] = b64e(bytes(64))
    ok, errors = verifier.verify_l1(tampered, bad_keyset)
    show("S5b L1 with small-order identity key, zero signature "
         "(expected FAIL)", ok, errors)

    print("\n=== S6 transparency gate (Section 10.8) ===")
    chain_ok, _, _ = verifier.verify_chain(receipt, log_text)
    label, is_l2 = verifier.assess_level(chain_ok, transparency_checked=False)
    print(f"no registration checked: {label} (L2 pass: {is_l2})")
    mock_registration = {"registered": True, "checked": True,
                         "type": "mock-local-record (not a real SCITT TS)"}
    label, is_l2 = verifier.assess_level(
        chain_ok, transparency_checked=mock_registration["checked"])
    print(f"mock registration checked: {label} (L2 pass: {is_l2})")

    print("\n=== S7 null optional field, validly signed (Section 4.1) ===")
    body = {k: v for k, v in receipt.items() if k != "signature"}
    body["output_text_hash"] = None
    null_receipt = dict(body)
    null_receipt["signature"] = sign_receipt(body)
    ok, errors = verifier.verify_l1(null_receipt, keyset)
    show("S7 L1 (expected FAIL despite valid signature)", ok, errors)

    print("\n=== S8 disclosure negatives ===")
    wrong = copy.deepcopy(disclosure)
    wrong["messages"] = [{"role": "user", "content": "A different question."}]
    ok, errors, _ = verifier.verify_disclosure(receipt, wrong)
    show("S8a disclosure with wrong messages (expected FAIL)", ok, errors)
    no_salt = {k: v for k, v in disclosure.items() if k != "salt"}
    ok, errors, _ = verifier.verify_disclosure(receipt, no_salt)
    show("S8b hash_only disclosure without salt (expected FAIL)", ok, errors)

    print("\n=== S9 log-to-log comparison (Section 10.5) ===")
    subset_log = ("FORMAT idemcore-log/v2\n" + "".join(
        f"{pi} {j} {h} {hc}\n" for (pi, j, h, hc) in positions[:5])
        + "CHAIN " + hashlib.sha256(
            b"idemcore-log/v2\n" + b"".join(
                f"{pi} {j} {h} {hc}\n".encode()
                for (pi, j, h, hc) in positions[:5])).hexdigest() + "\n")
    result, detail = verifier.compare_logs(log_text, subset_log)
    print(f"S9a subset comparison: {result} ({detail})")
    diverged = list(positions)
    pi, j, h, hc = diverged[3]
    diverged[3] = (pi, j, ("0" if h[0] != "0" else "1") + h[1:], hc)
    div_log = ("FORMAT idemcore-log/v2\n" + "".join(
        f"{a} {b} {c} {d}\n" for (a, b, c, d) in diverged)
        + "CHAIN " + hashlib.sha256(
            b"idemcore-log/v2\n" + b"".join(
                f"{a} {b} {c} {d}\n".encode()
                for (a, b, c, d) in diverged)).hexdigest() + "\n")
    result, detail = verifier.compare_logs(log_text, div_log)
    print(f"S9b diverged comparison: {result} ({detail})")


if __name__ == "__main__":
    main()
