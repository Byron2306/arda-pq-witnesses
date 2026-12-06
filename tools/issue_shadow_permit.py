"""Issue a non-authorizing shadow permit on an offline diagnostic signer."""

import argparse
import base64
import os
from pathlib import Path
import stat

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, load_pem_private_key, load_pem_public_key,
)

from arda_quorum.proposal import REVIEWED_REQUEST_SHA256, validate_request
from arda_quorum.quorum import canonical, need, sha, strict_load
from tools.shadow_admission import (
    INPUT_ERRORS, SHADOW_PERMIT_DOMAIN, SHADOW_PERMIT_SCHEMA, _distinct_shadow_key,
    _now, _permit_verifier, _pinned, _read, _reason,
)


def issue(*, plan, certificate, expected, now, private_key, shadow_key, release_key):
    _distinct_shadow_key(shadow_key, release_key)
    need(isinstance(private_key, Ed25519PrivateKey), "shadow_private_key_type")
    need(private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
         == shadow_key.public_bytes(Encoding.Raw, PublicFormat.Raw), "shadow_private_key_pin")

    plan, certificate = (strict_load(canonical(obj)) for obj in (plan, certificate))
    _permit_verifier().validate_plan(plan)
    need(plan["action"] == "activate", "shadow_activation_only")
    need(type(certificate) is dict and certificate.keys() == {"proposal", "votes"}
         and type(certificate["proposal"]) is dict and type(certificate["votes"]) is list
         and len(certificate["votes"]) == 3, "shadow_issue_certificate_shape")
    proposal = certificate["proposal"]
    binding = ("generation", "manifest_id", "manifest_digest")
    need(all(type(plan[k]) is type(expected[k]) is type(proposal[k])
             and plan[k] == expected[k] == proposal[k] for k in binding), "shadow_issue_candidate_binding")
    need(proposal["boot_id"] == expected["boot_id"] and all(
         proposal[k] == expected[k] for k in ("staging_request_sha256", "artifact_root_sha256",
                                              "deployment_sha256", "machine_id_sha256")),
         "shadow_issue_request_binding")
    expiries = [proposal["expires_at"], *(vote["payload"]["expires_at"] for vote in certificate["votes"])]
    need(type(now) is int and type(proposal["issued_at"]) is int
         and 0 < proposal["issued_at"] <= now and all(type(t) is int and now < t for t in expiries),
         "shadow_issue_certificate_window")
    # This is approval for an evaluation, not verification of the supplied
    # evidence. The shadow verifier checks all signatures and policy freshness.
    payload = dict(schema=SHADOW_PERMIT_SCHEMA, boot_id=expected["boot_id"],
                   plan_sha256=sha(canonical(plan)), certificate_sha256=sha(canonical(certificate)),
                   issued_at=now, expires_at=min(now + 120, *expiries),
                   production_cutover_authorized=False)
    signature = private_key.sign(SHADOW_PERMIT_DOMAIN + canonical(payload))
    return dict(payload=payload, signature_b64=base64.b64encode(signature).decode("ascii"))


def _private_pem(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_nlink == 1 and not info.st_mode & 0o077, "shadow_key_requires_private_file")
        raw = stream.read(8193)
    need(0 < len(raw) <= 8192, "shadow_private_key_size")
    return load_pem_private_key(raw, password=None)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("request", "plan", "certificate", "shadow-private-key", "shadow-public-key",
                 "release-public-key", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("plan", "certificate", "shadow-public-key", "release-public-key"):
        parser.add_argument("--" + name + "-sha256", required=True,
                            help="Independently approved input digest (canonical JSON for certificate)")
    args = parser.parse_args(argv)
    try:
        request_raw = _read(args.request)
        expected = validate_request(request_raw, REVIEWED_REQUEST_SHA256)
        plan = strict_load(_pinned(_read(args.plan, 8192), args.plan_sha256, "shadow_plan_pin"))
        need(plan["node_id"] == strict_load(request_raw)["node_id"], "shadow_plan_node_binding")
        certificate = strict_load(_read(args.certificate))
        _pinned(canonical(certificate), args.certificate_sha256, "shadow_issue_certificate_pin")
        shadow_key = load_pem_public_key(_pinned(_read(args.shadow_public_key, 8192),
                                                args.shadow_public_key_sha256, "shadow_diagnostic_key_pin"))
        release_key = load_pem_public_key(_pinned(_read(args.release_public_key, 8192),
                                                 args.release_public_key_sha256, "shadow_release_key_pin"))
        _distinct_shadow_key(shadow_key, release_key)
        permit = issue(plan=plan, certificate=certificate, expected=expected, now=_now(),
                       private_key=_private_pem(args.shadow_private_key),
                       shadow_key=shadow_key, release_key=release_key)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(canonical(permit))
    except INPUT_ERRORS as exc:
        print(canonical(dict(decision="REFUSE", reason=_reason(exc), production_authorized=False,
                             interlock="KEEP_CLOSED")).decode("ascii"))
        return 2
    print(canonical(dict(decision="SHADOW_PERMIT_WRITTEN", production_authorized=False,
                         interlock="KEEP_CLOSED", permit_sha256=sha(canonical(permit)))).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
