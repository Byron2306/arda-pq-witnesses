# Gen13 re-measured boot release

Gen13 exists because the 2026-11-28 trixie security updates (libc6 2.41-12+deb13u5,
libzstd1 1.5.7+dfsg-1+deb13u1) replaced four measured executables without fs-verity,
so the Gen12 boot restore refuses (`measured_exec_fsverity_unavailable`).

Gen13 reuses the existing release key (`ARDA_GEN12_RELEASE_ED25519_PKCS8_B64`, public pin
unchanged) and the existing `arda-release-authority` environment. Only the reviewed
template changes: `generation=13`, the new `manifest_id` and `manifest_digest`. The 569
release artifacts are unchanged. `production_admission_authorized` stays `false`; Gen14 is
still refused.

Flow
1. Build and stage the Gen13 manifest on the host (root, coordinated `projection_ctl stage`).
2. Generate the template request from the installed Gen12 payload plus the staged record.
3. Fill `GEN13_TEMPLATE_PIN` and `GEN13_MANIFEST_ID` in a reviewed commit; merge to `main`.
4. `python3 -I -B tools/gen12_release_authority.py encode-template --generation 13 --request REQ |
   gh secret set ARDA_GEN13_RELEASE_TEMPLATE_ZLIB_B64 --repo Byron2306/arda-pq-witnesses --env arda-release-authority`
5. Set `ARDA_RELEASE_APPROVED_COMMIT` to the merged `main` SHA and `ARDA_RELEASE_ENABLED=true`.
6. Dispatch `arda-release-gen13-boot.yml` on `main`; a required reviewer approves the environment.
7. `assemble --generation 13` locally; it verifies the signature against the pinned public key.
8. Set `ARDA_RELEASE_ENABLED` back to `false`.

Until step 3 both Gen13 constants are empty and every Gen13 path fails closed with
`gen13_template_not_pinned`.
