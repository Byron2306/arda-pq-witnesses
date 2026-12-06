# Gen14 disposable rehearsal

This patch is for the review checkout that already has the Gen12 authority-link
VM patch and the Gen14 production-admission candidate patch. Do not install it
in the signed production release.

The archived public artifact from run 44054255441 is only a synthetic
certificate commitment. The Sigstore lane verifies it with ARDA's existing
offline proof verifier and then expects changed certificate bytes and signature
bytes to be refused. Its pinned historical trust root is for this rehearsal
only. It does not provision today's admission trust or sign anything.

The QEMU lane passes fresh disposable keys and fixture evidence through the
candidate and the real pinned-map adapter. The test uses 137 actual fs-verity
files and independent throwaway ledgers. The Sigstore subprocess is explicitly
stubbed in this lane. A positive result requires 137 rows in each of both
kernel maps, selector readback at 14, a committed ledger, and the audit binding
before the writes. The negative cases must leave selector 12 and no review or
projection writes. The guest reports its Sigstore stub explicitly.

Passing both lanes is **not** an end-to-end pass for a single certificate.
That requires a Rekor proof for the same fresh certificate the candidate
consumes. It also requires the protected host entry and a reviewed trust
context before we arrange a new boot-bound quote or authorize any cutover.

## Same disposable certificate, real offline verifier

Run the same VM launcher with `--gen14-admission-rehearsal` and
`--same-cert-sigstore-python /absolute/path/to/Sigstore-4.5.0-venv/bin/python`.
The launcher copies the venv's packages into the disposable guest image.
The guest has no network or host-directory mount. It prints the hash of the
canonical disposable certificate and waits on a dedicated serial port for up
to 15 minutes. Do not reboot the guest while the hosted run is pending.

Follow the host's printed serial log until it prints
`GEN14_VM_CERTIFICATE_SHA256`. Submit only that digest to the existing
`arda-rekor-commitment.yml` workflow. This publishes a synthetic commitment
to public Rekor; it does not use a live boot quote or a production signing key.
Download the `arda-rekor-commitment` artifact and pass its directory, the printed
socket, and the same certificate digest to `tools.send_gen14_rekor_bundle`.
Do not send a bundle from a previous guest, even if that run passed.
The sender keeps the socket open until the guest acknowledges the full frame
and its bundle digest. `GEN14_REKOR_FRAME_WRITTEN` alone is not delivery.
`GEN14_REKOR_BUNDLE_ACKNOWLEDGED` confirms delivery, not Sigstore verification.

The original admission candidate calls the unmodified offline Sigstore
verifier inside the guest. Its witness and permit clock is a fixture clock.
The Sigstore verifier checks the real hosted bundle with the pinned historical
trust root. This exercises cryptographic verification and the kernel write
on one certificate, but it does not measure live evidence acquisition latency
or provision production trust. The guest must refuse the tampered signature
with no changes, then commit the correct certificate and the exact accepted
bundle digest. The host rejects a mixed run or a stubbed-only result.
