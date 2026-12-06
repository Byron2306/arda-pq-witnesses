# Acer-free R13 postboot observation

`tools.postboot_r13` verifies the current Lenovo boot against the **existing**
Cloudflare R13 v2 enrollment. It does not use the legacy LAN verifier. This
is a side-by-side observation lane, not a change to the installed postboot
unit, timer, Phase 4 grading policy, or enforcement state.

The generation-14 request is loaded by its reviewed file hash. It supplies
the machine, verifier, AK, approved PCR policy and kernel release pins. Its
old boot ID is not used as the expected boot for a postboot check. The
consumer reads the current local boot and rechecks the host after receipt
verification. It checks the signed challenge, raw TPM quote against the
approved AK and PCR tuple, signed receipt, and freshness. It never learns
an approved baseline from the submitted capture.

`R13_BOOT_EVIDENCE_PASS` means only that this evidence verified for the
checked host and boot. The TPM binds a client-reported Linux boot ID. The
lane does not replay the firmware event log, inspect BPF selectors, validate
journal state, or provide Phase 4 authorized states. It always reports
`legacy_phase4_equivalent=false`, `live_projection_verified=false`,
`production_authorized=false` and `interlock=KEEP_CLOSED`. Do not feed this
receipt to a consumer expecting a legacy signed-grade result.

## Run beside the live service

From the witness checkout, use the Python that has `cryptography` installed.
Set the three variables to the **existing, independently approved** public
inputs. Do not substitute the legacy LAN verifier's key or infer the PCR
policy from a quote. The preflight needs no token, TPM access, or network:

```bash
python3 -B -m tools.postboot_r13 --preflight \
  --verifier-public-key "$R13_VERIFIER_PUBLIC_KEY" \
  --ak-public-key "$R13_AK_PUBLIC_KEY" \
  --approved-pcrs "$R13_APPROVED_PCRS"
```

To independently consume an existing fresh `arda.r13.capture.v2` JSON
archive, replace `--preflight` with `--archive "$R13_CAPTURE"`. That mode
has no network or TPM actions. Historical or wrong-boot archives refuse.

For one deliberate live observation on Lenovo, replace `--preflight` with
`--capture-token-file "$R13_TOKEN_FILE" --ak-handle "$R13_AK_HANDLE"`.
Use the existing operator authorized to read the owner-only token file and
quote with the enrolled persistent AK on `/dev/tpmrm0`. Supply only the
token's path, never its contents. Do not start this by running the working
checkout as root merely to work around device permissions. Live mode
runs a hash-checked snapshot of the reviewed Cloudflare client and source
dependencies, requests a challenge and submits a TPM quote to the existing
Worker over HTTPS, then independently verifies the returned archive. It
does not extend a PCR or provision a key. Client scratch files are removed
and the only retained output from this tool is its JSON stdout receipt.

Keep the existing service enabled for the comparison. A live pass proves
the Acer-free hardware-evidence leg. Before removing the LAN dependency,
trace the installed postboot consumers and preserve any required local
enforcement and grade checks separately from R13. No unit or policy files
are changed by this patch.

```bash
python3 -B -m unittest discover -s tests -p test_postboot_r13.py -v
```
