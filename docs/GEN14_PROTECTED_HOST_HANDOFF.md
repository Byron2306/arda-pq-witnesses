# Gen14 protected host handoff

This is the source review checkpoint after the successful same-certificate
guest trial. It is not an install script or a live authorization.

## Close the permit boundary before exposing a host writer

Use `arda.gen14.admission_permit.v1` signed as Ed25519 over
`ARDA/GEN14/ADMISSION-AUTHORIZATION/v1\0` followed by canonical payload bytes.
The payload signs the exact activation plan, live boot, short validity window,
and the full context, certificate and Rekor bundle digests. It retains the
deterministic permit ID as the journal's single-use handle. The admission
verifier refuses otherwise valid legacy permits. The unmodified old permit
parser refuses the new schema and signed fields. Do not ask an existing
legacy or Gen12 boot signer to sign a legacy Gen14 activation permit.

The passing QEMU receipt establishes the serial, same-certificate Sigstore
and guest publication path at the earlier revision. The fixture generator
now uses the separate permit domain. The new format is verified in the
admission tests with fresh disposable keys, not claimed by the earlier VM
receipt.

## Host adapter readback

`tools.gen14_host_preflight.read_only_host_checkpoint(request_raw)` reads
the approved context and its independently provisioned SHA-256 pin beneath
`/etc/arda/gen14-admission`. A request cannot set these paths. It verifies
the existing Gen12 signed boot profile, matches its BPF object and R13
baseline to the reviewed target, and reads the current boot and Ring-0
cgroup handle. It correlates the boot restore and pinned authority link
receipts with their committed journal rows and the live BPF map IDs. It
requires the Gen12 selector, scoped-strict mode, expected policy state,
no lockdown, no unfinished projection intent and enough map headroom to
insert 137 target rows while preserving the configured free reserve.
It opens maps and the journal read-only. Its return is a live snapshot,
not a staging check, permit or activation verdict. No context is installed
or trusted merely by applying this patch.

## Before a cutover

The [host runtime stage](GEN14_HOST_RUNTIME_STAGE.md) packages the checkpoint
and verifies its executable inputs before import. It does not enable a host
writer.

1. Package the entry point and its full executable dependency closure
   separately from the existing signed Gen12 boot release. Review the
   interpreter and module search path, PQ verification binaries, Sigstore
   runtime and trust config, fixed profile paths, exact staged manifest
   identity and journal locations. The writable host coordinator must be the
   reviewed version which records admission evidence before BPF writes.
   Do not import a checkout from a privileged launcher or overwrite Gen12.
2. Generate a fresh unsigned request against the current host checkpoint.
   Independently approve and pin its context, then stage the exact manifest
   through the existing journaled staging path. Verify the ledger entry and
   manifest provenance before requesting a production permit. The previous
   `DRAFT_NOT_SIGNABLE` review and the prior-boot sealed request are not
   substitutes.
3. Establish the actual three provider votes and their key custody, including
   durable nonreuse for the Cloudflare HSS signer. Rekor is proof of logging,
   not the third vote. The supplied repository documents a reservation
   component but does not prove a deployed rollback-safe HSS signer. Measure
   the whole collection path against the raw R13 receipt lifetime before
   gathering real evidence. The disposable VM used a fixture clock.
4. Issue the short-lived new-format permit only after verifier, provider and
   transparency proof checks for the exact request. Recheck the host under
   the projection lock before consuming the review. Review recovery with the
   protected package. A scoped Gen14 activation is not a signed Gen14 cold
   boot. With the Gen12 boot profile still selected, later cold boot selects
   Gen12 and the monotonic watermark is not reset for a fresh Gen14 replay.

No production permit, live host installation, staging, service change,
selector write, new boot profile or signer deployment is part of this patch.

## Local verification

```bash
python3 -B -m unittest discover -s tests -p test_production_admission.py -v
python3 -B -m unittest discover -s tests -p 'test_gen14*.py' -v
```
