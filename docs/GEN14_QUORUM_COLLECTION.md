# Gen14 quorum collection inside the R13 window

Status: design plus the GitHub-side pieces (ready-first Rekor and permit, inbox helper).
Not run against live providers. No production action.

## The constraint

The host verifier (`tools/production_admission.activate`) calls `verify_with_r13` with the
activation clock. `r13_bridge.PinnedR13.verify` requires `issued_at <= now < expires_at` and a
challenge window of at most 120 s; the proposal must sit inside the R13 window, the votes inside
the proposal, and the permit must expire no later than the certificate. So everything from the
R13 challenge to the activation call must finish within **120 s**:

capture → 3 votes → certificate → Rekor bundle → permit → evidence install → activate.

## What existed before this change

| Piece | State on 2026-12-06 |
|---|---|
| GitHub vote | Ready-first workflow on `candidate/cloudflare-hss-v5-20261115` (one real vote on 19 Nov over the old request). Signing key is a **repository** secret, so environment protection does not cover it. |
| HF vote | Space `Byron230686/arda-pq-policy-witness` is PAUSED and runs the renewal-only image (last change 16 Nov; an earlier RUNTIME_ERROR was never diagnosed). The review runtime is not deployed. |
| Cloudflare vote | Release-vote adapter deployed 16 Nov; `/healthz` answers `CF_RELEASE_NOT_CONFIGURED`. Needs the release config and `ARDA_CF_REVIEW_CLIENT_TOKEN`. Burn-before-sign leaf markers in `Byron2306/arda-hss-leaf-anchor` (ruleset active). |
| Rekor | `arda-rekor-commitment.yml` dispatched after the certificate, then environment approval, a cold runner and a pip install: typically 60–120 s on its own. |
| Permit | Same dispatch-after-certificate shape. |
| End-to-end timing | Never measured (the VM rehearsal used a fixture clock). |

## What this change adds

* `arda-rekor-commitment.yml`: optional `session`. The run installs the pinned Sigstore client
  and trust root first, uploads `arda-rekor-ready`, then waits on `arda-rekor-inbox/<session>`
  for the digest. Identity (`…/arda-rekor-commitment.yml@refs/heads/main`) is unchanged, so the
  installed Rekor policy stays valid.
* `arda-gen14-permit.yml`: ready-first mode and `not_after` (see GEN14_PERMIT_AUTHORITY.md).
* `tools/gen14_inbox.py`: dispatch, wait-ready, post (review/rekor/permit envelopes that match
  each reader byte for byte), wait-artifact; prints elapsed seconds for each call.

## Collection order (one attempt)

Before the capture (no clock running):
1. Providers ready: HF Space awake and healthy; CF `/healthz` = `release_review_only`.
2. Dispatch ready-first runs: review (candidate ref), Rekor (main), permit (main). Approve the
   Rekor and permit deployments. Wait for the three readiness artifacts.

Inside 120 s:
3. R13 capture (host, root).
4. Build the proposal request; post it to the GitHub review inbox and to HF and CF in parallel.
5. Collect the three votes, assemble the certificate, verify it locally with the pinned R13 gate.
6. Post the certificate digest to the Rekor inbox; download the bundle; verify offline.
7. Post `{certificate, bundle, permit_id, not_after}` to the permit inbox; download the permit.
8. Install the evidence and call activation (root, `sudo -v` done beforehand).

Rough budget with warm runners: capture 5 s, votes 15–25 s, Rekor 15–30 s, permit 10–20 s,
activation canary and journal 10–30 s: about 55–110 s. That is inside 120 s but without much
margin, so **measure it first** with a rehearsal that stops before activation. A failed attempt
costs one Cloudflare HSS leaf (its vote) and one Rekor entry; it does not consume the host
review.

## Still open

* HF review runtime deployment and a healthy start.
* Cloudflare release configuration (`tools/prepare_cf_review.py`, after the final request).
* A host collector that drives steps 3–8 in one process (this change provides the parts).
* The GitHub signer secret is repository-scoped; moving it into the `arda-pq-review`
  environment needs the key value, which no one can read back. Accept or re-enroll later.
* After 2026-12-16 14:52 SAST the enrollment policy expires and every vote is refused until a
  renewal. The Cloudflare worker has no existing-key renewal route for a new ceremony.
