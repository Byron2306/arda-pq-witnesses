"""Verify the archived public synthetic Rekor proof through ARDA and real Sigstore."""
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from arda_quorum.quorum import canonical, sha, strict_load
from tools import verify_rekor_commitment as rekor

ROOT = Path(__file__).resolve().parents[1] / "tests/fixtures/rekor-run-44054255441"
FILES = {
    "published-trusted-root.json": "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66",
    "public-commitment.json.sigstore.json": "743a18837a389fa102593705a69b9f8f181b621e5c77cf17c758603cdabae878",
    "synthetic-certificate.json": "c4b5636bc909014b70c00a50dda2817d8ae05a06e954f4acde636711db570b3c",
}
LOG_ID = "cf1199155bddd051268d1f16ac5c0c75c009f6fb5a63f4177f8e18d7051e3fa0"


def fixture():
    data = {}
    for name, expected in FILES.items():
        raw = (ROOT / name).read_bytes()
        if sha(raw) != expected:
            raise ValueError("archived_fixture_pin:" + name)
        data[name] = raw
    return data


def rejected(check, expected):
    try:
        check()
    except ValueError as why:
        if str(why) != expected:
            raise
    else:
        raise ValueError("modified_fixture_accepted")


def main():
    # Debian user's isolated venv. No package install, TUF refresh, or submission here.
    installed = version("sigstore")
    if installed not in {"4.5.0", "4.5.1"}:
        raise ValueError("expected_sigstore_4_5")
    files = fixture()
    trust_root = strict_load(files["published-trusted-root.json"])
    # Verification uses only the trust root. No signing endpoints are configured.
    trust = canonical({"mediaType": rekor.TRUST_TYPE, "trustedRoot": trust_root,
                       "signingConfig": {"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json"}})
    policy = canonical({"schema": rekor.SCHEMA, "certificate_identity": rekor.IDENTITY,
                        "oidc_issuer": rekor.ISSUER, "trust_config_sha256": sha(trust),
                        "rekor_log_id_sha256": LOG_ID})
    with TemporaryDirectory(prefix="arda-archived-sigstore-") as work:
        root = Path(work)
        def put(name, raw):
            p = root / name
            p.write_bytes(raw)
            return p
        original = put("certificate.json", files["synthetic-certificate.json"])
        bundle = put("bundle.json", files["public-commitment.json.sigstore.json"])
        trust_path = put("trust.json", trust)
        policy_path = put("policy.json", policy)
        def verify(cert, path):
            return rekor.verify(cert, path, trust_path, policy_path, sha(policy))
        result = verify(original, bundle)
        if result["transparency_verified"] is not True or result["certificate_sha256"] != FILES["synthetic-certificate.json"]:
            raise ValueError("wrong_archived_certificate")
        changed = strict_load(original.read_bytes())
        changed["proposal"]["generation"] += 1
        edited = put("changed.json", canonical(changed))
        rejected(lambda: verify(edited, bundle), "sigstore_verification_refused")
        changed_bundle = strict_load(bundle.read_bytes())
        signature = changed_bundle["messageSignature"]["signature"]
        changed_bundle["messageSignature"]["signature"] = ("A" if signature[0] != "A" else "B") + signature[1:]
        edited_bundle = put("changed-bundle.json", canonical(changed_bundle))
        rejected(lambda: verify(original, edited_bundle), "sigstore_verification_refused")
    print(f"GEN14_REAL_OFFLINE_SIGSTORE=PASS version={installed} run=44054255441")
    print("GEN14_ARCHIVED_CERTIFICATE_AND_SIGNATURE_TAMPER=REFUSED")
    print("GEN14_SIGSTORE_SCOPE=ARCHIVED_SYNTHETIC_CERTIFICATE_ONLY")


if __name__ == "__main__":
    main()
