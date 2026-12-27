# Reproduction report: signed AI inference receipts in draft-wick-ai-inference-receipt-02

Date: 2026-12-27
Experimenter: Tokachi Kamimura, VeritasChain Standards Organization (VSO)
Code: `producer.py`, `verifier.py`, `run_repro.py`, `air_common.py` in this
directory; raw output in `repro-output.txt`; artefacts in `samples/`.
Status: computation only, fully local. Nothing was sent or posted anywhere.
Runs are deterministic: two consecutive runs of `run_repro.py` produced
byte-identical output.
Keys and salts are deterministic throwaway TEST values derived from fixed
dummy strings (see `air_common.py` / `producer.py`). No real credentials
are used anywhere.

## Sources

- Draft: "Signed Receipts for AI Inference: Receipt, Hash Log and
  Verification Levels", draft-wick-ai-inference-receipt-02, D. Wick
  (Idemcore), 25 December 2026, expires 28 June 2027.
  Read at https://www.ietf.org/archive/id/draft-wick-ai-inference-receipt-02.html
  (text version used for extraction:
  https://www.ietf.org/archive/id/draft-wick-ai-inference-receipt-02.txt).

## What the draft proposes

- A **receipt** is a small JSON object in a canonical JSON encoding
  (Section 4: keys sorted by UTF-16 code unit, no whitespace, UTF-8 with
  non-ASCII literal, whole numbers only in ±(2^53−1); an optional field
  with value `null` is invalid and MUST be rejected even if the signature
  verifies, Section 4.1). It is signed with Ed25519 over the payload
  `"idemcore-receipt/r1\n" || canonical_json(receipt without "signature")`
  (Section 7.5), with **strict** Ed25519 acceptance checks (Section
  7.5.1): reject S ≥ L, non-canonical encodings of A or R (y ≥ p, not on
  curve, x = 0 with sign bit set), and small-order A or R.
- Commitments use a **tagged hash** (Section 2.2):
  `H(tag, p1..pk) = SHA-256("idemcore/" || tag || "/r1" || 0x00 ||
  u64le(len(p1)) || p1 || ...)`.
  `prompt_hash = H("prompt", salt, canonical_json(messages))`,
  `output_token_hash = H("tokens", salt, u32le token ids)`,
  `output_text_hash = H("text", salt, UTF-8(normalize(text)))`, where
  `normalize` is NFC + whitespace-run collapsing (Section 7.2.2). The
  salt is a per-request 32-byte value for `hash_only` receipts and the
  empty string for `full` receipts (Section 7.2.1).
- A **format v2 hash log** (`idemcore-log/v2`, Section 5) has one line
  `pi j h hc` per position and a final `CHAIN` line, where
  `CHAIN = SHA-256("idemcore-log/v2\n" || position lines in file order,
  each with its trailing LF)`. Comment and reserved lines are not hashed.
- Receipt formats: r1/r2 commit to a legacy public token log via
  `chain_digest` (Section 6); **r6-draft** (Section 7.4, 21 required
  fields) commits to a format v2 log via `log_format`/`log_chain` and
  MUST NOT carry `chain_digest`/`chain_check`.
- The **public key set** is an OKP JWK Set (Section 8); `kid` is
  `"ed25519:"` plus the first 16 hex characters of SHA-256 of the raw
  public key, and a JWK whose `kid` does not match its key bytes MUST be
  rejected.
- **Verification levels** (Section 10):
  - **L1 (signature, §10.1)**: schema/format validation, `key_id` naming
    a key in the verifier's trusted (pinned) set, strict signature
    verification. Offline. §10.1.1 separates three claims — signature
    validity, issuer trust, and trust at issuance; an L1 pass shows the
    first two w.r.t. the pinned set, not the third.
  - **Chain check (§10.2)** (the draft's "L2: Chain" procedure):
    recompute the log's CHAIN / chain_digest, require equality with the
    receipt, and require the position count to equal
    `prompt_tokens + output_tokens`.
  - **Disclosure (§10.3)**: recompute the commitments for each supplied
    value (messages / token ids / answer text) with the salt; a
    `hash_only` check without the salt fails.
  - **L3 (replay, §10.4)**: an independent engine build re-runs the
    request; the reproduced chain digest must equal the receipt's.
  - **Log-to-log comparison (§10.5)**: exact `MATCH`, `MATCH (subset)`
    (always reported as a subset), or `MISMATCH` with the first
    divergent `(pi, j)`.
  - **Transparency gate (§10.8)**: L1 MAY be done standalone/offline,
    but **verification at L2 and above REQUIRES that the receipt is
    registered with an append-only transparency log and that the
    verifier has checked the registration** (e.g. a SCITT Receipt,
    RFC 9942). A passing chain check without a checked registration
    MUST NOT be presented as an L2 pass; it MAY be reported as the
    §10.2 chain check alone.
- **Appendix C** (informative) maps a receipt to a SCITT Signed
  Statement: payload = the canonical JSON receipt (or a digest of it),
  content type (3) = a media type for the receipt JSON (not registered),
  alg (1) = EdDSA, kid (4) = the receipt's `key_id`, CWT iss (1) = the
  receipt issuer, CWT sub (2) = `receipt_id`; the COSE_Sign1 signature
  is separate from the receipt's own Ed25519 signature, and the
  inference receipt stays verifiable on its own (L1) whether or not it
  is registered.
- The draft also defines an audit export with hash-chained events and
  Merkle-tree signed daily roots (Section 9) and a draft signed refusal
  (Section 11); see "Not implemented" below.
- **Test vectors in the draft**: the §5.5 format v2 example log (CHAIN
  `f4ce37fd...8a6c`); the §7.7 example r6-draft receipt signed with a
  published throwaway test key; Appendix D lists further vector files
  in the open verifier repository (with SHA-256 values), signing
  payload digests (D.1), and a full disclosure vector (D.2).

## Experiment design

- `producer.py` simulates an inference service: a deterministic run of
  6 prompt + 3 output positions. Per-position digests use a documented
  local serialisation (the draft leaves the engine's serialisation to
  the engine, Section 5.4): `h = SHA-256("sim-output-<pi>-<j>")`,
  `hc = SHA-256("sim-choice-<pi>-<j>")` for output positions and the
  SHA-256 of the empty string elsewhere. It emits an r6-draft receipt
  (hash_only), the JWK key set, and a disclosure bundle.
- `verifier.py` is an independent verifier: it imports nothing from the
  producer and re-implements canonical JSON, the tagged hash,
  `normalize`, format v2 parsing/CHAIN, r6-draft field validation,
  strict Ed25519 checks (point decoding, canonicality, small-order via
  multiplication by 8) plus the Ed25519 equation via the `cryptography`
  library, L1, the §10.2 chain check, disclosure, §10.5 comparison, and
  the §10.8 level gate.
- Draft-vector scenarios V1–V3 use only values printed in the draft
  text itself; no external repository was fetched.

Scope limits (what this reproduction does NOT implement, and therefore
does not confirm): receipt formats r1/r2 and the legacy public token
log (Section 6), including server-side `chain_check`; the audit export
(Section 9: event chain, Merkle daily roots); signed refusals
(Section 11); L3 replay (no second engine build exists in this
experiment); claim 3 of §10.1.1 (trust at issuance — no key validity
periods or revocation data); a real SCITT Transparency Service
registration and SCITT Receipt checking (Section 10.8 / Appendix C) —
the transparency input to the level gate is a mock local record,
labelled as such; the COSE_Sign1 wrapping of Appendix C; JSON Schema
validation as such (field rules were implemented directly from
Sections 7.2/7.4); transition rules of Section 14.

## Results

| Scenario | Setup | Result |
|---|---|---|
| V1 draft §5.5 log vector | Recompute CHAIN of the published 8-position log | **PASS** — recomputed CHAIN equals the published `f4ce37fd...8a6c`; the file's SHA-256 also equals the Appendix D value `d2a1890e...152f5` |
| V2 draft §7.7 receipt | Signing payload digest + L1 with the published throwaway test JWK | **PASS** — digest equals Appendix D.1 (`bcfaa631...87b6`); L1 passes |
| V3 draft App. D.2 disclosure | Recompute prompt/token/text commitments from the published salt, messages, ids, text | **PASS** — all three commitments match; signing payload digest equals D.1 (`27712f6d...8f6`). L1 not checked: the receipt's public key is not printed in the draft |
| S1 normal | Local receipt + log + disclosure | L1 **PASS**; chain check **PASS** (9 positions); disclosure **PASS** (all three commitments); log vs itself **MATCH** |
| S2 receipt tampering | `output_tokens` changed after signing | L1 **FAIL** — signature does not verify |
| S3a log tampering, stale CHAIN | One `h` changed, CHAIN line untouched | Chain check **FAIL** — CHAIN mismatch |
| S3b log tampering, re-chained | One `h` changed and CHAIN recomputed by the operator | The log is internally consistent, but chain check **FAIL** — `log_chain` mismatch against the signed receipt |
| S4 position dropped | Log rebuilt with 8 positions, receipt re-signed over the short chain to isolate the count check | Chain check **FAIL** — positions 8 ≠ prompt+output 9 |
| S5a strict S+L | Signature's S replaced by S+L | L1 **FAIL** — `E_STRICT_S` |
| S5b strict small order | Identity public key + zero signature | L1 **FAIL** — `E_STRICT_SMALL_ORDER` |
| S6 level gate (§10.8) | Chain check passes, no registration checked | Reported as **chain check only — NOT an L2 pass**; with a checked mock registration record, reported as **L2** |
| S7 null optional field | `output_text_hash: null`, validly signed over the exact body | **FAIL** — rejected under Section 4.1 despite the valid signature |
| S8a disclosure, wrong messages | Disclosed messages differ from the committed ones | **FAIL** — prompt_hash does not match |
| S8b disclosure, no salt | hash_only disclosure without the salt | **FAIL** — hash_only disclosure needs the salt |
| S9a log comparison, subset | Candidate log covering 5 of 9 positions, all shared keys agreeing | **MATCH (subset)**, reported as a subset |
| S9b log comparison, diverged | One `h` differs at position (0, 3) | **MISMATCH** — first divergence at (0, 3), `h` differs |

All outcomes matched the draft's specified behaviour, including the
three vectors taken from the draft text. Re-running the experiment
reproduced the identical output.

## Observations

1. **The §10.8 gate changes what a passing chain check may be called.**
   In S1/S6 the §10.2 chain check passes fully, yet without a checked
   transparency registration the result must not be presented as "L2".
   Tooling that collapses §10.2 into a boolean "L2: pass" would
   overstate the result under this draft; the level label and the
   registration state have to be reported together. This is the same
   shape of issue as in the earlier agent-evidence reproduction
   (results that are reports, not bare PASS/FAIL).
2. **A log alone does not detect its own operator's rewrite; the
   signed receipt does.** In S3b the re-chained log is a perfectly
   valid format v2 log for a different history. Detection came from
   the receipt's signed `log_chain`. §10.8's registration requirement
   addresses the complementary case (records withheld entirely),
   which neither the log nor the receipt can detect on its own.
3. **Strict Ed25519 is load-bearing for cross-verifier agreement.**
   The S+L and small-order artefacts in S5 are exactly the cases
   RFC 8032 leaves open and libraries differ on; the draft's §7.5.1
   rules make the outcome implementation-independent, and both were
   rejected before the verification equation was consulted.
4. **The draft's own vectors are self-contained for r6-draft.** The
   §5.5 log, the §7.7 receipt (with its test key printed in the text)
   and the D.2 disclosure vector were all checkable from the draft
   alone, including the D.1 payload digests — a verifier can be
   validated against the draft without fetching the external
   repository. The disclosure receipt is the exception: its key is
   not printed, so only its commitments, not its signature, could be
   checked from the text.

## Files

- `air_common.py` — producer-side helpers (canonical JSON, tagged
  hash, normalize, log builder, signing; throwaway test key).
- `producer.py` — simulated inference service; writes `samples/`.
- `verifier.py` — independent verifier (no producer imports).
- `run_repro.py` — draft vectors V1–V3 and scenarios S1–S9.
- `repro-output.txt` — recorded run output.
- `samples/` — `honest.log`, `honest-receipt.json`, `keyset.json`,
  `disclosure.json` (locally produced), and `draft-v2-example.log`,
  `draft-r6-example-receipt.json`, `draft-disclosure-receipt.json`
  (values taken verbatim from the draft text). All samples are text;
  no binary samples were generated, so no `.b64` companions are needed.

Run: `.venv/bin/python run_repro.py` (Python 3.12, dependency:
`cryptography`).

Computation only. Nothing was sent or posted anywhere. No GitHub
repository was created and nothing was pushed.
