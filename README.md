# ai-inference-receipt-repro

Local reproduction experiment for draft-wick-ai-inference-receipt-02
("Signed Receipts for AI Inference: Receipt, Hash Log and Verification
Levels"): canonical-JSON Ed25519 receipts (format r6-draft) committing
to a format v2 per-position hash log, offline L1 signature
verification, the Section 10.2 chain check, selective disclosure, and
the Section 10.8 rule that L2 and above require a checked transparency
registration.

- `REPORT.md` — full report: draft summary, design, per-scenario
  results, observations, and the list of items not implemented.
- `repro-output.txt` — raw output of the run recorded for the report.
- `producer.py` — simulated inference service; writes the honest
  artefacts to `samples/` (throwaway test key and dummy salt only).
- `verifier.py` — independent verifier (imports nothing from the
  producer): canonical JSON, tagged hash, format v2 log parsing and
  CHAIN, r6-draft field validation, strict Ed25519 checks
  (Section 7.5.1), L1, chain check, disclosure, log-to-log comparison,
  and the Section 10.8 level gate.
- `run_repro.py` — draft vectors V1–V3 and scenarios S1–S9.
- `air_common.py` — encoding/signing helpers used by the producer only.
- `samples/` — the locally produced log, receipt, key set and
  disclosure bundle, plus the draft's own §5.5 log and §7.7 / D.2
  receipts taken verbatim from the draft text. All samples are text;
  no binary samples were generated, so no `.b64` companions are needed.

## Results

All scenario outcomes matched the draft's specified behaviour
(see `REPORT.md` for the full report):

- V1–V3 (draft vectors): the §5.5 log's CHAIN, the §7.7 receipt's
  signing payload digest and L1 under its published test key, and the
  Appendix D.2 disclosure commitments all recompute exactly.
- S1 (normal): L1 PASS, chain check PASS, disclosure PASS.
- S2 (receipt tampered after signing): L1 FAIL (signature).
- S3a (log tampered, stale CHAIN): chain check FAIL (CHAIN mismatch).
- S3b (log tampered and re-chained by the operator): chain check FAIL
  (`log_chain` mismatch against the signed receipt).
- S4 (one position dropped): chain check FAIL (position count).
- S5 (strict Ed25519): S+L signature FAILs with `E_STRICT_S`;
  small-order identity key FAILs with `E_STRICT_SMALL_ORDER`.
- S6 (level gate, Section 10.8): a passing chain check without a
  checked transparency registration is reported as the chain check
  only, NOT as an L2 pass; with a checked (mock, local-only)
  registration record it is reported as L2.
- S7 (optional field present as `null`, validly signed): rejected
  under Section 4.1.
- S8 (disclosure negatives): wrong messages FAIL; hash_only disclosure
  without the salt FAILs.
- S9 (log comparison): subset log reports `MATCH (subset)`; a
  diverged log reports `MISMATCH` at the first divergent position.

Not implemented (see REPORT.md): r1/r2 and the legacy token log, the
audit export (Section 9), signed refusals (Section 11), L3 replay,
trust-at-issuance (claim 3), a real SCITT Transparency Service
registration / SCITT Receipt check, and the Appendix C COSE wrapping.

Run: `.venv/bin/python run_repro.py` (Python 3.12, dependency:
`cryptography`).
Deterministic: repeated runs produce byte-identical output.

Computation only. Nothing was sent or posted anywhere.
