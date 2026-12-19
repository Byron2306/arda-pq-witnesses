"""Reference witness core for the gen16 quorum (shared by the HF Space and GitHub workflow references).

NOT DEPLOYED. Pure verification + vote assembly; signing is a caller-supplied hook. No network I/O.
Each witness pins its OWN copy of: AK public key (PEM, from tpm2_readpublic -f pem at enrollment), PCR baseline,
release record, enrollment sha, quorum policy sha. It never trusts values the attester sends without comparing them
to those pins.
"""
from __future__ import annotations

import base64
import hashlib
import struct
import sys
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verdict_quorum as vq  # noqa: E402

TPM_GENERATED_VALUE = 0xFF544347
TPM_ST_ATTEST_QUOTE = 0x8018
TPM_ALG_SHA256 = 0x000B


class AttestError(ValueError):
    pass


def _tpm2b(buf: bytes, off: int) -> Tuple[bytes, int]:
    if off + 2 > len(buf):
        raise AttestError("truncated TPM2B")
    (n,) = struct.unpack_from(">H", buf, off)
    off += 2
    if off + n > len(buf):
        raise AttestError("truncated TPM2B body")
    return buf[off:off + n], off + n


def parse_quote(attest: bytes) -> Dict[str, Any]:
    """Parse TPMS_ATTEST (type quote). Returns extra_data, selection {hashalg: [pcr...]}, pcr_digest, clock info."""
    off = 0
    magic, typ = struct.unpack_from(">IH", attest, off); off += 6
    if magic != TPM_GENERATED_VALUE:
        raise AttestError("not TPM_GENERATED")
    if typ != TPM_ST_ATTEST_QUOTE:
        raise AttestError("not a quote")
    signer, off = _tpm2b(attest, off)
    extra, off = _tpm2b(attest, off)
    clock, reset, restart, safe = struct.unpack_from(">QIIB", attest, off); off += 17
    (fw,) = struct.unpack_from(">Q", attest, off); off += 8
    (count,) = struct.unpack_from(">I", attest, off); off += 4
    sel: Dict[int, List[int]] = {}
    for _ in range(count):
        alg, size = struct.unpack_from(">HB", attest, off); off += 3
        bits = attest[off:off + size]; off += size
        sel[alg] = [i * 8 + b for i, byte in enumerate(bits) for b in range(8) if byte >> b & 1]
    digest, off = _tpm2b(attest, off)
    if off != len(attest):
        raise AttestError("trailing bytes in TPMS_ATTEST")
    return {"qualified_signer": signer.hex(), "extra_data": extra.hex(), "clock": clock, "reset_count": reset,
            "restart_count": restart, "safe": safe, "firmware": fw, "selection": sel, "pcr_digest": digest.hex()}


def verify_ak_signature(ak_pub_pem: str, attest: bytes, sig: bytes, sig_alg: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    pub = serialization.load_pem_public_key(ak_pub_pem.encode())
    try:
        if sig_alg == "ecdsa-p256-sha256" and isinstance(pub, ec.EllipticCurvePublicKey):
            if len(sig) == 64:  # raw r||s
                sig = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            pub.verify(sig, attest, ec.ECDSA(hashes.SHA256()))
        elif sig_alg == "rsassa-sha256" and isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, attest, padding.PKCS1v15(), hashes.SHA256())
        else:
            return False
        return True
    except InvalidSignature:
        return False


def pcr_digest(values: Dict[str, str], pcrs: List[int]) -> str:
    return hashlib.sha256(b"".join(bytes.fromhex(values[str(p)]) for p in sorted(pcrs))).hexdigest()


class Pins:
    def __init__(self, ak_pub_pem: str, baseline: Dict[str, str], baseline_sha256: str, release_id: str,
                 boot_deployment_fields_sha256: str, enrollment_sha256: str, quorum_policy_sha256: str, ek_pub_sha256: str):
        self.__dict__.update(locals()); del self.__dict__["self"]


def check_request(request: Dict[str, Any], pins: Pins, now: datetime, skew_s: int = 120,
                  max_round_ttl_s: int = 900, seen_rounds: Optional[set] = None) -> List[Dict[str, str]]:
    checks: List[Dict[str, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        c = {"name": name, "result": "pass" if ok else "fail"}
        if detail and not ok:
            c["detail"] = detail[:512]
        checks.append(c)

    errs = vq.validate_request(request)
    add("request_shape_v16", not errs, ",".join(errs))
    if errs:
        return checks
    rnd = request["round"]
    try:
        iss, exp = vq.parse_time(rnd["issued_at"]), vq.parse_time(rnd["expires_at"])
        sk = timedelta(seconds=skew_s)
        fresh = iss - sk <= now <= exp + sk and (exp - iss).total_seconds() <= max_round_ttl_s and len(rnd["nonce"]) == 64
    except vq.QuorumError as e:
        fresh = False
    add("round_fresh", fresh)
    if seen_rounds is not None:
        key = (rnd["round_id"], rnd["nonce"])
        add("round_not_replayed", key not in seen_rounds)
    host = request["host"]
    add("ak_pinned", hashlib.sha256(pins.ak_pub_pem.encode()).hexdigest() == host.get("ak_pub_sha256")
        and host.get("ak_pub_pem") == pins.ak_pub_pem)
    add("ek_pinned", host.get("ek_pub_sha256") == pins.ek_pub_sha256)
    q = request["quote"]
    try:
        attest, sig = base64.b64decode(q["attest_b64"]), base64.b64decode(q["signature_b64"])
        add("quote_signature", verify_ak_signature(pins.ak_pub_pem, attest, sig, q["sig_alg"]))
        info = parse_quote(attest)
        add("quote_nonce_bound", info["extra_data"] == vq.quote_qualifying_data(rnd["nonce"]))
        sel = info["selection"].get(TPM_ALG_SHA256, [])
        need = [int(p) for p in vq.REQUIRED_PCRS]
        add("quote_pcr_selection", set(need) <= set(sel), f"selected {sel}")
        vals = request["pcrs"]["values"]
        ok_dig = all(str(p) in vals for p in sel) and pcr_digest(vals, sel) == info["pcr_digest"] == request["pcrs"]["pcr_digest"]
        add("quote_pcr_digest", ok_dig)
    except (AttestError, ValueError, KeyError, struct.error) as e:
        add("quote_parse", False, str(e))
        vals = request["pcrs"]["values"]
    diff = [p for p, v in pins.baseline.items() if vals.get(p) != v]
    add("pcr_baseline", not diff and request["policy"]["baseline_sha256"] == pins.baseline_sha256,
        "mismatch pcr " + ",".join(diff) if diff else "baseline sha")
    sb = request["software_binding"]
    add("software_binding", sb.get("release_id") == pins.release_id
        and sb.get("boot_deployment_fields_sha256") == pins.boot_deployment_fields_sha256)
    pol = request["policy"]
    add("enrollment_pinned", pol.get("enrollment_sha256") == pins.enrollment_sha256)
    add("quorum_policy_pinned", pol.get("quorum_policy_sha256") == pins.quorum_policy_sha256)
    add("ek_chain_verified", request["ek_chain"].get("result") == "verified")
    return checks


def build_vote(request: Dict[str, Any], checks: List[Dict[str, str]], *, witness_id: str, witness_class: str,
               key_id: str, sig_scheme: str, seq: int, now: datetime, ttl_s: int = 600,
               sign: Callable[[bytes], bytes], evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    decision = "approve" if all(c["result"] == "pass" for c in checks) else "reject"
    v = {"schema": vq.VOTE_SCHEMA, "witness_id": witness_id, "witness_class": witness_class, "key_id": key_id,
         "sig_scheme": sig_scheme, "round_id": request["round"]["round_id"], "nonce": request["round"]["nonce"],
         "request_digest": vq.request_digest(request), "quorum_policy_sha256": request["policy"]["quorum_policy_sha256"],
         "tier": request["policy"]["tier"], "decision": decision, "checks": checks, "issued_at": vq.fmt_time(now),
         "expires_at": vq.fmt_time(now + timedelta(seconds=ttl_s)), "seq": seq, "signature": ""}
    if evidence:
        v["evidence"] = evidence
    v["signature"] = base64.b64encode(sign(vq.vote_signing_bytes(v))).decode()
    return v
