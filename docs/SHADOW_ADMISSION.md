# Offline shadow admission

The witness repo's shadow check evaluates whether the supplied evidence for
the pinned generation-14 staging request meets the diagnostic admission
contract. It runs as an ordinary user and prints one JSON receipt. It does not
open a review, permit, or projection journal, query or write a selector,
submit an attestation, request a signature, or install a release. The
existing verification tools use private temporary files for verification.

`WOULD_ADMIT` (exit 0) means **only** that the signatures, cross-bindings and
freshness checks on the supplied evidence passed. `REFUSE` (exit 2) includes
the failing stage and a reason. Both carry `evidence_only: true`,
`live_state_checked: false`, `production_authorized: false`, and
`interlock: KEEP_CLOSED`. A result is not a signed permit. This check does not
test whether a review or permit was previously consumed, whether a ledger or
selector matches the plan, whether a signer is protected against state
rollback, or whether the runtime permits production cutover.

## Inputs

- The unchanged reviewed staging request supplies the candidate identity and
  R13 verifier, AK, and policy pins. The command requires the local machine
  and boot to match it. If either differs, obtain and review a new staging
  request rather than substituting a boot ID.
- The operator-approved activation plan, diagnostic public key, and release
  public key are each pinned by a separate SHA-256 of the exact file bytes.
  Obtain those expected hashes, the enrollment pin, and the Rekor policy pin
  from reviewed inputs, independently of the evidence submitter. The plan
  is not derived from the presented permit. The release public key is used
  only to reject reuse of the production key in the diagnostic role.
- The supplied signed review certificate must contain all three PQ votes and
  bind the fresh raw R13 quote and receipt. The offline Sigstore bundle must
  prove inclusion for the same certificate commitment under the pinned
  Rekor policy and trust snapshot.
- Supply a signed `arda.pq.shadow_permit.v1` for the exact plan, certificate
  and boot whose expiry is no later than the review evidence. It uses a
  distinct Ed25519 key and signature domain, and its
  `production_cutover_authorized` is always false. Production permits are
  rejected here, and the reviewed production verifier rejects this envelope
  even if given the diagnostic public key.

## Issue a diagnostic permit off-box

Use an independently approved, dedicated diagnostic Ed25519 key. Do not use
the production private key or place the diagnostic private key on Lenovo.
For an authorized diagnostic issuance, run on the offline signer:

```bash
python3 -B -m tools.issue_shadow_permit \
  --request inputs/generation14-staging-request.json \
  --plan "$PLAN" --plan-sha256 "$PLAN_SHA256" \
  --certificate "$CERTIFICATE" --certificate-sha256 "$CERTIFICATE_SHA256" \
  --shadow-private-key "$SHADOW_PRIVATE_KEY" \
  --shadow-public-key "$SHADOW_PUBLIC_KEY" --shadow-public-key-sha256 "$SHADOW_PUBLIC_KEY_SHA256" \
  --release-public-key "$RELEASE_PUBLIC_KEY" --release-public-key-sha256 "$RELEASE_PUBLIC_KEY_SHA256" \
  --output "$PERMIT"
```

The helper pins the reviewed plan and canonical certificate, checks their
candidate and boot bindings, and signs at most 120 seconds of diagnostic
authority ending no later than any declared vote expiry. It writes a new
owner-only permit file and refuses to overwrite one. Permit issuance does
not attest the underlying evidence. Transfer only the resulting permit and
public key to the evaluator. Do not issue a permit merely to test setup.

## Verify on Lenovo

Use the existing verification Python environment with `cryptography` and
`sigstore` installed, and the repo's verified native HSS backend and OpenSSL
PQ verifier. File variables and `*_SHA256` values below refer to independently
reviewed local inputs. Do not use a private signing key as a key input.

```bash
python3 -B -m tools.shadow_admission \
  --request inputs/generation14-staging-request.json \
  --plan "$PLAN" --plan-sha256 "$PLAN_SHA256" \
  --certificate "$CERTIFICATE" --capture "$R13_CAPTURE" --permit "$PERMIT" \
  --enrollment "$ENROLLMENT" --enrollment-sha256 "$ENROLLMENT_SHA256" \
  --release-public-key "$RELEASE_PUBLIC_KEY" \
  --release-public-key-sha256 "$RELEASE_PUBLIC_KEY_SHA256" \
  --shadow-public-key "$SHADOW_PUBLIC_KEY" --shadow-public-key-sha256 "$SHADOW_PUBLIC_KEY_SHA256" \
  --r13-verifier-public-key "$R13_VERIFIER_PUBLIC_KEY" \
  --r13-ak-public-key "$R13_AK_PUBLIC_KEY" --approved-pcrs "$APPROVED_PCRS" \
  --rekor-bundle "$REKOR_BUNDLE" --rekor-trust-config "$REKOR_TRUST_CONFIG" \
  --rekor-policy "$REKOR_POLICY" --rekor-policy-sha256 "$REKOR_POLICY_SHA256"
```

Without a live evidence set, run the disposable regression suite after the
normal native build. It exercises real PQ, R13 and Ed25519 checks with fixture
keys. It substitutes only the external offline Sigstore subprocess response.

```bash
python3 -B -m unittest discover -s tests -p test_shadow_admission.py -v
```

Stage the public keys, reviewed plan and independently approved pins before
opening a fresh R13 window. Rehearse the Rekor verifier on archived artifacts
separately. An archived proof can establish transparency for its exact old
commitment, but it cannot refresh expired review signatures or stand in for
a proof for a new certificate. No hosted workflow or HSS signer is invoked
by either CLI above.
