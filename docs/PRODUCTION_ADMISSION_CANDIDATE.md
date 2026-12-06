# Gen14 production-admission candidate

Offline implementation and disposable tests only. This is not a packaging
manifest, install script, approved context, live signer, or cutover command.
Do not copy the reviewed runtime sources over the Lenovo's signed release.

The unmodified Lenovo keeps its signed Gen12 boot profile. The new candidate
distinguishes that profile from a future review context that binds the current
boot deployment digest, exact request SHA-256, enrolled PQ keys, release public
key, and Rekor trust policy. The approved context pin must come from an
independent protected source, not from the evidence bundle.

A freshly reviewed request must include the exact `activation_plan`, with the
measured manifest's boot scope and the prior selector. The request stays
non-authorizing. The three witness signatures cover the entire request hash,
so the scope path, numerical scope ID, prior selector, and target identity
cannot be swapped independently. The original sealed request does not qualify
because it has no such plan and was made for a prior boot.

The verifier checks the raw TPM challenge, quote and receipt, all three enrolled
PQ signatures, the offline Rekor proof for the same certificate, and the
release-signed permit. The Gen14 permit has its own schema and signature
domain, and signs the exact trusted context, certificate and Rekor bundle
digests as well as binding them into its permit ID. The generic projection
permit verifier does not accept it, even when tested under the same public key.
Authorization cannot come from a public readback summary or a PASS flag.

The consumer holds the projection lock while rechecking the boot, machine,
signed boot profile, scope, and prior selector, then reserves the witness
review durably. The projection coordinator records the evidence binding before
preparing rows. Its existing journal still owns selector writes, permit
consumption, final readback, rollback, and quarantine. A failure between the
journals can burn a review without changing the selector. Bare activation via
`projection_ctl apply` is refused in this candidate.

## Verification and remaining wiring

```bash
python3 -B -m unittest discover -s tests -p test_production_admission.py -v
```

Tests use real fixture TPM/Ed25519 and PQ signatures and the existing SQLite
journals with a disposable file selector. The external Sigstore subprocess
is stubbed, and no host release, pin, ledger, or signer is used.

See [the protected host handoff](GEN14_PROTECTED_HOST_HANDOFF.md) for the
read-only checkpoint, the distinct permit scope and the remaining activation,
packaging and signing work. No production key, permit, raw current quote or
production review has been issued here.
