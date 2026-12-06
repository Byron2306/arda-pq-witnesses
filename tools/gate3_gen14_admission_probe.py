"""Exercise the Gen14 admission candidate against disposable real kernel maps."""
import base64
import copy
from pathlib import Path
import os
import struct
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from arda_quorum.proposal import MANIFEST_FIELDS, public_commitment, validate_request
from arda_quorum.quorum import DOMAIN, canonical, sha
from backend.services.measured_identity import MeasuredProjectionGenerationStore
from backend.services.projection_bpf import BpfProjectionAdapter, CONTRACTS, MAP_NAMES, cgroup_kernel_id
from backend.services.projection_coordinator import ProjectionCoordinator
from backend.services.projection_journal import Journal
from tools import production_admission as admission
from arda_quorum.journal import ReviewJournal
from test_quorum import QuorumTests
from test_r13_bridge import R13BridgeTests
from test_rekor_commitment import RekorCommitmentTests


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def command(*args):
    subprocess.run(args, check=True, timeout=20, stdout=subprocess.DEVNULL)


def probe(work, pin_mount, boot, measurement):
    need(os.geteuid() == 0 and Path("/gate3/gen14-admission-rehearsal").is_file()
         and "arda_gate3_vm=1" in Path("/proc/cmdline").read_text().split()
         and os.stat("/proc/self/ns/mnt").st_ino != os.stat("/proc/1/ns/mnt").st_ino
         and subprocess.run(["systemd-detect-virt", "--vm"], capture_output=True, timeout=5).returncode == 0
         and work.parent == Path("/work") and pin_mount.parent == work
         and os.path.ismount(pin_mount), "disposable Gate 3 guest required")
    same_cert = Path("/gate3/gen14-real-sigstore").is_file()
    with TemporaryDirectory(prefix="gen14-rehearsal-", dir=work) as name:
        root = Path(name)
        fixture = root / "files"
        fixture.mkdir()
        policy = "gate3-disposable-gen14-policy"
        scope_path = Path(admission.RING)
        pins = pin_mount / "gen14-rehearsal"
        pins.mkdir(mode=0o700)
        made_parent = not scope_path.parent.exists()
        scope_created = False
        store = adapter = None
        signers_ready = False
        try:
            scope_path.parent.mkdir(exist_ok=True)
            scope_path.mkdir()  # Never adopt a pre-existing scope.
            scope_created = True
            scope = cgroup_kernel_id(scope_path)
            for name, (ks, vs) in CONTRACTS.items():
                kind = "hash" if name in ("active_generation_map", "measured_exec_map", "verity_identity_map") else "array"
                command("bpftool", "map", "create", str(pins / name), "type", kind,
                        "key", str(ks), "value", str(vs), "entries", str(8192 if kind == "hash" else 1),
                        "name", MAP_NAMES[name][:15])

            def seed(name, key, value):
                command("bpftool", "map", "update", "pinned", str(pins / name),
                        "key", "hex", *[f"{b:02x}" for b in key],
                        "value", "hex", *[f"{b:02x}" for b in value])

            import hashlib
            seed("state_map", bytes(4), struct.pack("<I", 3))
            seed("policy_state_map", bytes(4), hashlib.sha256(policy.encode()).digest()[:8] + struct.pack("<II", 1, 1))
            seed("active_generation_map", struct.pack("<Q", scope), struct.pack("<Q", 12))

            artifacts, entries = {}, []
            for i in range(569):
                path = fixture / f"file-{i:03}"
                data = f"ARDA disposable Gen14 test file {i:03}\n".encode("ascii")
                path.write_bytes(data)
                artifacts[str(path)] = sha(data)
                if i >= 137:
                    continue
                command("fsverity", "enable", str(path))
                m = measurement.open_measured(str(path))
                try:
                    entries.append(dict(path=str(path), workload_digest="sha256:" + sha(data),
                                        fs_verity_algorithm_id=m.algorithm, fs_verity_digest=m.digest.lower()))
                finally:
                    m.close()
            manifest = dict(schema_version="arda.measured_manifest.v1", manifest_id="measured-guest-gen14",
                            generation=14, node_id="guest", policy_generation=policy,
                            audience="arda-measured-preflight", attestation_result_id=None,
                            attestation_evidence_digest=None, issued_at="1970-01-01T00:15:00+00:00",
                            expires_at="1970-01-01T00:20:00+00:00", entries=entries,
                            cgroup_id=admission.RING.removeprefix("/sys/fs/cgroup"), cgroup_kernel_id=scope)
            md = "sha256:" + sha(canonical({k: manifest[k] for k in MANIFEST_FIELDS}))
            plan = dict(action="activate", scope_id=scope, scope_path=str(scope_path), generation=14,
                        prior_generation=12, node_id="guest", manifest_id=manifest["manifest_id"],
                        manifest_digest=md)
            manifests = root / "manifests"
            manifests.mkdir()
            (manifests / "fixture.json").write_bytes(canonical(manifest))
            journal = Journal(root / "projection", boot_id=lambda: boot, clock=lambda: 1000)
            store = MeasuredProjectionGenerationStore(str(root / "measured.sqlite3"))
            with journal.bootstrap(dict(plan, action="stage")) as tx:
                store.stage(dict(generation=14, node_id="guest", manifest_id=manifest["manifest_id"],
                                 manifest_digest=md, cgroup_id=manifest["cgroup_id"], cgroup_kernel_id=scope,
                                 enforcement_mode="fsverity_strict", policy_generation=policy,
                                 checked_paths=[e["path"] for e in entries],
                                 loader_digest_specs=[f"{e['fs_verity_algorithm_id']}:{e['fs_verity_digest']}" for e in entries]))
                tx.prepared({})
                tx.publish_intent()
                tx.published()
                tx.commit()
            adapter = BpfProjectionAdapter(store, pin_root=pins, manifest_dir=manifests)
            coordinator = ProjectionCoordinator(journal, adapter)

            QuorumTests.setUpClass()
            signers_ready = True
            R13BridgeTests.setUpClass(boot_id=boot)
            r13 = R13BridgeTests
            pq = QuorumTests
            first = str(fixture / "file-000")
            deployment = dict(artifacts=artifacts, bpf_object_path=first, production_admission_authorized=False,
                              generation=14, manifest_id=plan["manifest_id"], node_id="guest", manifest_digest=md,
                              subject_machine_id_sha256=sha(b"disposable machine"),
                              r13_subject_node_id=r13.pins["node_id"],
                              r13_policy_sha256=r13.pins["policy_sha256"],
                              r13_ak_spki_sha256=r13.pins["ak_spki_sha256"],
                              r13_verifier_spki_sha256=r13.pins["verifier_spki_sha256"])
            request = canonical(dict(status="SEALED_UNSIGNED", interlock="KEEP_CLOSED",
                production_authorized=False, boot_id=boot, generation=14, manifest_id=plan["manifest_id"],
                manifest_digest=md, node_id="guest", manifest=manifest, deployment=deployment,
                staged_artifact_count=569, measured_entry_count=137, candidate_object_sha256=artifacts[first],
                activation_plan=plan))
            expected = validate_request(request, sha(request))
            capture = canonical(r13.capture)
            expected["r13_evidence_sha256"] = sha(capture)
            cert = copy.deepcopy(pq.certificate)
            cert["proposal"].update(expected, issued_at=1000)
            for vote in cert["votes"]:
                v = vote["payload"]
                v.update(issued_at=1000, proposal_sha256=sha(canonical(cert["proposal"])))
                vote["signature_b64"] = base64.b64encode(pq.signers.sign(v["provider"], DOMAIN + canonical(v))).decode("ascii")

            fixture_rekor = RekorCommitmentTests()
            try:
                fixture_rekor.setUp()
                bundle_path, trust_path, policy_path, policy_pin = (
                    fixture_rekor.bundle_path, fixture_rekor.trust_path,
                    fixture_rekor.policy_path, fixture_rekor.policy_pin)
                if same_cert:
                    from tools import gen14_vm_sigstore_handoff as handoff
                    certificate_sha = sha(canonical(cert))
                    bundle_path = root / "hosted-rekor.json"
                    bundle_path.write_bytes(handoff.receive(certificate_sha))
                    trust_path, policy_path, policy_pin = handoff.trusted_files(root)

                release = Ed25519PrivateKey.generate()
                pem = release.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
                context = canonical(dict(schema=admission.SCHEMA, request_sha256=sha(request),
                    current_boot_deployment_sha256=sha(b"disposable boot"), enrollment_sha256=sha(canonical(pq.policy)),
                    release_key_pem_sha256=sha(pem), rekor_policy_sha256=policy_pin))
                context_hash, cert_hash, bundle_hash = (sha(context), sha(canonical(cert)),
                                                        sha(bundle_path.read_bytes()))
                permit_id = admission.bound_permit_id(context_hash, cert_hash, bundle_hash)
                body = dict(plan, schema=admission.PERMIT_SCHEMA, permit_id=permit_id, boot_id=boot,
                            context_sha256=context_hash, certificate_sha256=cert_hash,
                            rekor_bundle_sha256=bundle_hash,
                            issued_at=1000, expires_at=1100, production_cutover_authorized=True)
                permit = canonical(dict(payload=body, signature_b64=base64.b64encode(
                    release.sign(admission.PERMIT_SIGNING_DOMAIN + canonical(body))).decode("ascii")))
                review = ReviewJournal(root / "review.sqlite3", backends=pq.backend, clock=lambda: 1000)
                snapshot = lambda: dict(boot_id=boot, machine_id_sha256=deployment["subject_machine_id_sha256"],
                    boot_deployment_sha256=sha(b"disposable boot"), scope_id=cgroup_kernel_id(scope_path),
                    scope_path=str(scope_path), live_selector=adapter.active(scope))

                sigstore_rc = 1
                def offline_fixture(argv, **kwargs):
                    need("--offline" in argv and Path(argv[-1]).read_bytes() == canonical(public_commitment(cert)),
                         "wrong commitment delivered to Sigstore boundary")
                    return subprocess.CompletedProcess(argv, sigstore_rc)

                args = dict(context_raw=context, context_sha256=sha(context), request_raw=request,
                    enrollment_raw=canonical(pq.policy), release_public_pem=pem,
                    r13_verifier_pem=r13.public, r13_ak_pem=r13.ak_public,
                    approved_pcrs_raw=canonical(r13.profile), certificate_raw=canonical(cert), capture_raw=capture,
                    permit_raw=permit, bundle_path=bundle_path, trust_path=trust_path,
                    rekor_policy_path=policy_path, review_journal=review,
                    coordinator=coordinator, live_snapshot=snapshot)

                def reject(which, **overrides):
                    try:
                        admission.activate(**(args | overrides))
                    except ValueError as exc:
                        need(str(exc) == which, "unexpected admission refusal: " + str(exc))
                    else:
                        raise RuntimeError("admission accepted refused fixture")
                    with review.connect() as db:
                        need(db.execute("SELECT count(*) FROM reviews").fetchone()[0] == 0, "refusal consumed review")
                    need(adapter.active(scope) == 12 and all(not adapter.maps[n].rows() for n in
                         ("measured_exec_map", "verity_identity_map")), "refusal changed measured maps")
                    need(len(journal.rows()) == 1, "refusal created projection transaction")

                if same_cert:
                    from arda_quorum.quorum import strict_load
                    # Keep the same certificate. Only tamper with the bundle.
                    # The resulting refusal must come from real Sigstore, before
                    # permit-ID matching, review reservation or kernel writes.
                    changed = strict_load(bundle_path.read_bytes())
                    signature = changed["messageSignature"]["signature"]
                    changed["messageSignature"]["signature"] = ("A" if signature[0] != "A" else "B") + signature[1:]
                    changed_path = root / "bad-bundle.json"
                    changed_path.write_bytes(canonical(changed))
                    reject("admission_r13_or_quorum_refused", capture_raw=b'{"status":"PASS"}')
                    reject("sigstore_verification_refused", bundle_path=changed_path)
                    result = admission.activate(**args)
                    need(result["binding"]["certificate_sha256"] == certificate_sha
                         and result["binding"]["rekor_bundle_sha256"] == sha(bundle_path.read_bytes()),
                         "same certificate and bundle were not recorded")
                    print("GEN14_VM_REAL_SIGSTORE_TAMPER=REFUSED", flush=True)
                else:
                    with patch.object(admission.rekor, "subprocess",
                                      SimpleNamespace(run=offline_fixture, DEVNULL=subprocess.DEVNULL)):
                        reject("admission_r13_or_quorum_refused", capture_raw=b'{"status":"PASS"}')
                        reject("sigstore_verification_refused")
                        sigstore_rc = 0
                        result = admission.activate(**args)
                need(result["phase"] == "COMMITTED" and adapter.active(scope) == 14,
                     "disposable kernel selector did not commit")
                record = store.get_record(plan["manifest_id"])
                need(record["state"] == "active", "disposable measured ledger did not commit")
                row, = [r for r in journal.rows() if r["txid"] == result["txid"]]
                kinds = [op["kind"] for op in row["operations"]]
                need(kinds.index("production_admission_evidence") < kinds.index("bpf_update"),
                     "admission binding was not recorded before map writes")
                need(all(len(adapter.maps[n].rows()) == 137 for n in
                         ("measured_exec_map", "verity_identity_map")), "wrong kernel projection count")
            finally:
                fixture_rekor.doCleanups()
        finally:
            if signers_ready:
                QuorumTests.tearDownClass()
            if adapter is not None:
                adapter.close()
            if store is not None:
                store.close()
            for p in pins.iterdir():
                p.unlink()
            pins.rmdir()
            if scope_created:
                scope_path.rmdir()
            if made_parent:
                scope_path.parent.rmdir()
    print("GEN14_VM_REKOR_BOUNDARY=" + ("REAL_OFFLINE_SIGSTORE" if same_cert else "STUBBED"), flush=True)
    print("GEN14_VM_ADMISSION_KERNEL=PASS", flush=True)
