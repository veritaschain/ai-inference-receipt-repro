#!/usr/bin/env python3
"""Simulated inference service (producer) for the reproduction.

Builds, deterministically:
  * a format v2 hash log for a simulated run (6 prompt + 3 output positions)
  * an r6-draft receipt over it, signed with a throwaway test key
  * the public key set (JWK Set) for that key
  * a disclosure bundle (salt, messages, output token ids, output text)
    for the hash_only receipt

All values are synthetic. The salt is a fixed dummy 32-byte value derived
from a fixed test string; the signing key is a fixed dummy seed (see
air_common.py). Nothing here is a real credential.
"""

import hashlib
import json
import os
import struct

from air_common import (KEY_ID, b64url, build_log, canonical_json, keyset,
                        sign_receipt, sim_positions, tagged_hash, normalize)

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")

# Fixed dummy disclosure values (test only).
SALT = hashlib.sha256(b"test-only-dummy-salt/ai-inference-receipt-repro").digest()
MESSAGES = [{"role": "user", "content": "Example question for the reproduction."}]
OUTPUT_TOKEN_IDS = [101, 2023, 7]
OUTPUT_TEXT = "  Example\u00a0answer   text. "
PARAMS = {"temperature": 0, "decoding": "greedy"}  # opaque commitment input


def build_run():
    positions = sim_positions(6, 3)
    log_text = build_log(positions)
    chain = [l for l in log_text.splitlines() if l.startswith("CHAIN ")][0].split()[1]

    receipt = {
        "receipt_version": "r6-draft",
        "receipt_id": "rcpt_000000000000000000000101",
        "issued_at": "2026-12-27T00:00:00.000Z",
        "tenant_id": "00000000-0000-4000-8000-000000000000",
        "model_id": "example-model",
        "weights_hash": hashlib.sha256(b"dummy-weights-for-repro").hexdigest(),
        "engine_version": "example-engine-1",
        "engine_build": hashlib.sha256(b"dummy-engine-build-for-repro").hexdigest(),
        "privacy": "hash_only",
        "prompt_hash": tagged_hash("prompt", SALT, canonical_json(MESSAGES)),
        # params_hash is opaque to verifiers (Section 7.2); the producer-local
        # construction used here is SHA-256 of the canonical params object.
        "params_hash": hashlib.sha256(canonical_json(PARAMS)).hexdigest(),
        "variant": 0,
        "decoding": "greedy",
        "prompt_tokens": 6,
        "output_tokens": 3,
        "output_token_hash": tagged_hash(
            "tokens", SALT, b"".join(struct.pack("<I", t) for t in OUTPUT_TOKEN_IDS)),
        "output_text_hash": tagged_hash(
            "text", SALT, normalize(OUTPUT_TEXT).encode("utf-8")),
        "log_format": "idemcore-log/v2",
        "log_chain": chain,
        "log_ref": "idemcore://logs/rcpt_000000000000000000000101",
        "finish_reason": "stop",
        "key_id": KEY_ID,
    }
    receipt["signature"] = sign_receipt(receipt)
    disclosure = {
        "salt": b64url(SALT),
        "messages": MESSAGES,
        "output_token_ids": OUTPUT_TOKEN_IDS,
        "output_text": OUTPUT_TEXT,
    }
    return log_text, receipt, disclosure


def main():
    os.makedirs(SAMPLES, exist_ok=True)
    log_text, receipt, disclosure = build_run()
    with open(os.path.join(SAMPLES, "honest.log"), "w") as f:
        f.write(log_text)
    with open(os.path.join(SAMPLES, "honest-receipt.json"), "wb") as f:
        f.write(canonical_json(receipt) + b"\n")
    with open(os.path.join(SAMPLES, "keyset.json"), "wb") as f:
        f.write(canonical_json(keyset()) + b"\n")
    with open(os.path.join(SAMPLES, "disclosure.json"), "wb") as f:
        f.write(canonical_json(disclosure) + b"\n")
    print("producer: wrote honest.log, honest-receipt.json, keyset.json, "
          "disclosure.json")


if __name__ == "__main__":
    main()
