# Gen14 admission permit authority (dedicated key)

A separate Ed25519 role whose only output is an `arda.gen14.admission_permit.v1`
envelope, the permit that `tools/production_admission.verify_admission_permit` and
`tools/gen14_host_activation.run_activation` require. It is **not** the Gen12 boot
continuity key (`arda-release-authority`), not a PQ witness, not R13 and not Rekor.
It cannot sign a boot deployment or a projection permit. The Gen12 key cannot sign
this permit, because the host pins this key's PEM through
`approved-context.json.release_key_pem_sha256`.

## What exactly is signed (matches the verifier)

`signature = Ed25519(key, b"ARDA/GEN14/ADMISSION-AUTHORIZATION/v1\0" || canonical(payload))`,
where `canonical` = sorted keys, `(",", ":")` separators, ASCII. The payload has exactly these
fields:

| field | value |
|---|---|
| `action, scope_id, scope_path, generation, prior_generation, node_id, manifest_id, manifest_digest` | the reviewed activation plan: `activate`, 14, prior 12, `/sys/fs/cgroup/system.slice/arda-ring0.service`, node `debian` |
| `schema` | `arda.gen14.admission_permit.v1` |
| `boot_id` | the live boot |
| `issued_at`, `expires_at` | runner clock, `0 < expires_at - issued_at <= 300` |
| `production_cutover_authorized` | `true` |
| `context_sha256, certificate_sha256, rekor_bundle_sha256` | approved context pin, canonical three-witness certificate, Rekor bundle |
| `permit_id` | `sha256(b"ARDA/GEN14/ADMISSION-PERMIT/v1\0" || ctx || cert || bundle)[:32 hex]` |

The envelope is `{"payload": …, "signature_b64": <88 chars>}`. The test suite runs the
real `verify_admission_permit` against a permit from this signer whenever the Gen14 code
is in the tree.

## Single use

* **Host (authoritative):** `permit_id` is deterministic over the context, certificate and
  Rekor bundle. The review journal consumes the witness review exactly once, and the
  projection journal records the permit and binding. The host never accepts a review twice.
* **Signer:** the run is named `ARDA Gen14 permit <permit_id>`. Before it touches the key,
  the signer lists this workflow's runs and refuses if an earlier run with that name
  **succeeded**. Runs are serialized by a concurrency group. A run that failed before
  signing does not block a retry.
* **Pins:** the environment variables pin the exact plan hash, context hash and boot_id.
  A permit for anything else is refused before the key is decoded. Re-pin them for each
  activation attempt.

## Setup (Byron; once)

1. Create the environment, restricted to `main`, with Byron as required reviewer:

```bash
R=Byron2306/arda-pq-witnesses E=arda-gen14-permit-authority
gh api -X PUT repos/$R/environments/$E --input - <<'JSON'
{"wait_timer":0,"prevent_self_review":false,
 "reviewers":[{"type":"User","id":132565250}],
 "deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}
JSON
gh api -X POST repos/$R/environments/$E/deployment-branch-policies -f name=main -f type=branch
gh api repos/$R/environments/$E -q '{rules:[.protection_rules[].type], branch:.deployment_branch_policy}'
```

   (`prevent_self_review` must be false while Byron is both the dispatcher and the only
   reviewer. Add a second reviewer and set it true if one exists.)

2. Generate the key into the environment (the private key never touches a file and is
   never printed): `bash tools/gen14_permit_keygen.sh ~/arda-gen13-prep/out/gen14-permit-public.pem`.
   Record the printed `ARDA_GEN14_PERMIT_PUBLIC_PEM_SHA256` somewhere off the Lenovo as well.

3. After this branch is merged to main, set the environment variables:

```bash
gh variable set ARDA_GEN14_PERMIT_PUBLIC_PEM_SHA256 --body <pin>        --repo $R --env $E
gh variable set ARDA_GEN14_PERMIT_APPROVED_COMMIT  --body <merged sha> --repo $R --env $E
gh variable set ARDA_GEN14_PERMIT_ENABLED          --body false        --repo $R --env $E
```

## Per activation (Byron, with the host steps in GEN14-RUNBOOK.md)

1. Pin the attempt: `ARDA_GEN14_PERMIT_PLAN_SHA256` (sha256 of the canonical plan),
   `ARDA_GEN14_PERMIT_CONTEXT_SHA256` (= `approved-context.sha256`) and
   `ARDA_GEN14_PERMIT_BOOT_ID`. Then set `ARDA_GEN14_PERMIT_ENABLED=true`.
2. Dispatch `arda-gen14-permit.yml` on main with the plan (base64), boot_id, the three
   digests, the expected permit_id and `ttl_seconds` (default 300). Approve the
   environment. Download the `arda-gen14-admission-permit` artifact.
3. Check it offline:
   `python3 tools/gen14_permit_authority.py verify --permit gen14-permit.json --public-key gen14-permit-public.pem --public-key-sha256 <pin> --plan plan.json --boot-id <boot> --context-sha256 <ctx> --now`.
4. Install it as `/etc/arda/gen14-admission/evidence/permit.json` (root) and activate
   **inside the 300 s window**. Approval plus runner start usually takes 30–90 s, so
   prepare every other evidence file first.
5. Set `ARDA_GEN14_PERMIT_ENABLED=false`.

## Trust boundary

Anyone who can administer the repository, change this environment or approve its
deployments can mint a permit for the pinned plan. A permit alone authorizes nothing: the
host still needs the pinned context, a valid three-witness quorum with fresh R13 evidence,
Rekor proof, the live checkpoint and the canary gate. This is not an HSM.

## Ready-first mode (required for a live activation)

`production_admission.activate` re-verifies the raw R13 capture with the activation clock, and
the challenge lives at most 120 s (`r13_bridge`: `issued_at <= now < expires_at`, window <= 120).
The permit must also expire no later than the certificate (`permit.expires_at <= checked
expires_at`). A permit dispatched only after the certificate exists, and then waiting on
environment approval and a cold runner, does not fit. Ready-first mode moves all of that
before the capture:

1. Pin `ARDA_GEN14_PERMIT_PLAN_SHA256`, `ARDA_GEN14_PERMIT_CONTEXT_SHA256`,
   `ARDA_GEN14_PERMIT_BOOT_ID` and set `ARDA_GEN14_PERMIT_ENABLED=true`.
2. Dispatch with `plan_b64`, `boot_id`, `context_sha256`, `ttl_seconds` and a fresh `session`
   (`python3 tools/gen14_inbox.py session`). Approve the deployment. The key-free step
   `sign --ready-only` re-checks the pins and uploads `arda-gen14-permit-ready`.
3. After the certificate and Rekor bundle exist, post
   `{certificate_sha256, rekor_bundle_sha256, permit_id, not_after}` with
   `tools/gen14_inbox.py post --kind permit` (branch `arda-gen14-permit-inbox/<session>`).
   `not_after` is the certificate's `proposal.expires_at`; the permit's `expires_at` is clipped to
   it and the signer refuses if fewer than 5 s would remain.
4. The signing step reads the inbox (bound to session, run id and attempt; canonical; exact
   fields), refuses a permit_id that already has an artifact or a successful run, signs, and
   uploads `arda-gen14-admission-permit-<permit_id>`.

Direct mode (all inputs at dispatch) still works and also accepts `not_after`.
