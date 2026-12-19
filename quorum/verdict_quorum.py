"""ARDA gen16 k-of-n remote witness quorum (grader side). Pure stdlib + optional 'cryptography' for Ed25519.

Design: gen16/quorum/QUORUM-DESIGN.md. Nothing here performs network I/O, signing or spending.
grade_quorum() turns (gen16 request, votes, policy) into an arda.quorum.certificate.v1 dict.
Outcomes: green | contested (a valid reject vetoed) | insufficient (fewer than k valid approvals / missing required /
too few domains) | invalid_request.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional

REQUEST_DOMAIN = b"ARDA-GEN16-VERDICT-REQUEST\x00"
VOTE_DOMAIN = b"ARDA-GEN16-QUORUM-VOTE\x00"
POLICY_DOMAIN = b"ARDA-GEN16-QUORUM-POLICY\x00"
QUOTE_DOMAIN = b"ARDA-GEN16-QUOTE\x00"
CERT_DOMAIN = b"ARDA-GEN16-QUORUM-CERT\x00"
REQUEST_SCHEMA = "arda.verdict_request.v16"
VOTE_SCHEMA = "arda.quorum.vote.v1"
POLICY_SCHEMA = "arda.quorum.policy.v1"
CERT_SCHEMA = "arda.quorum.certificate.v1"
TEST_SCHEMES = {"test-hmac-sha256"}
REQUIRED_PCRS = ("0", "1", "4", "7", "8", "9", "11")
VOTE_FIELDS = {"schema", "witness_id", "witness_class", "key_id", "sig_scheme", "round_id", "nonce", "request_digest",
               "quorum_policy_sha256", "tier", "decision", "checks", "issued_at", "expires_at", "seq", "signature"}
VOTE_OPTIONAL = {"evidence"}

Verifier = Callable[[bytes, bytes, bytes], bool]  # (public_key, message, signature) -> ok


class QuorumError(ValueError):
    pass


# ---------------------------------------------------------------- canonical form and digests
def _reject_floats(o: Any) -> None:
    if isinstance(o, float):
        raise QuorumError("floats are not allowed in canonical JSON")
    if isinstance(o, dict):
        for k, v in o.items():
            if not isinstance(k, str):
                raise QuorumError("non-string key")
            _reject_floats(v)
    elif isinstance(o, (list, tuple)):
        for v in o:
            _reject_floats(v)


def canonical(obj: Any) -> bytes:
    _reject_floats(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def request_digest(request: Dict[str, Any]) -> str:
    return sha256_hex(REQUEST_DOMAIN + canonical(request))


def policy_sha256(policy: Dict[str, Any]) -> str:
    return sha256_hex(POLICY_DOMAIN + canonical(policy))


def quote_qualifying_data(nonce_hex: str) -> str:
    return sha256_hex(QUOTE_DOMAIN + bytes.fromhex(nonce_hex))


def vote_signing_bytes(vote: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in vote.items() if k != "signature"}
    return VOTE_DOMAIN + canonical(body)


def vote_sha256(vote: Dict[str, Any]) -> str:
    return sha256_hex(canonical(vote))


def parse_time(s: str) -> datetime:
    if not isinstance(s, str) or not s.endswith("Z") or len(s) != 20:
        raise QuorumError(f"bad timestamp {s!r}")
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def fmt_time(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- signature verifiers
def _ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except ImportError:  # pragma: no cover
        raise QuorumError("scheme_unavailable:ed25519")
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def _test_hmac_verify(key: bytes, msg: bytes, sig: bytes) -> bool:
    return hmac.compare_digest(hmac.new(key, msg, hashlib.sha256).digest(), sig)


def default_verifiers(allow_test_schemes: bool = False) -> Dict[str, Verifier]:
    """slh-dsa-sha2-192s and hss-lms-sha256-h10 must be injected (e.g. pyspx / the CF repo's Python HSS verifier);
    without them those votes are invalid with reason scheme_unavailable, never silently accepted."""
    v: Dict[str, Verifier] = {"ed25519": _ed25519_verify}
    if allow_test_schemes:
        v["test-hmac-sha256"] = _test_hmac_verify
    return v


# ---------------------------------------------------------------- replay cache
class ReplayCache:
    """(witness_id, round_id) -> vote sha256, and round nonce -> round_id. Optional JSON persistence (grader state dir,
    never /var/lib/arda from this code). Entries older than retention are pruned on save."""

    def __init__(self, path: Optional[str] = None, retention_days: int = 30):
        self.path = path
        self.retention = timedelta(days=retention_days)
        self.votes: Dict[str, Dict[str, str]] = {}
        self.nonces: Dict[str, Dict[str, str]] = {}
        if path and os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            self.votes, self.nonces = d.get("votes", {}), d.get("nonces", {})

    def seen_vote(self, witness_id: str, round_id: str) -> Optional[str]:
        e = self.votes.get(f"{witness_id}|{round_id}")
        return e["sha"] if e else None

    def record_vote(self, witness_id: str, round_id: str, sha: str, now: datetime) -> None:
        self.votes.setdefault(f"{witness_id}|{round_id}", {"sha": sha, "at": fmt_time(now)})

    def nonce_round(self, nonce: str) -> Optional[str]:
        e = self.nonces.get(nonce)
        return e["round_id"] if e else None

    def record_nonce(self, nonce: str, round_id: str, now: datetime) -> None:
        self.nonces.setdefault(nonce, {"round_id": round_id, "at": fmt_time(now)})

    def save(self, now: datetime) -> None:
        if not self.path:
            return
        cut = now - self.retention
        keep = lambda d: {k: v for k, v in d.items() if parse_time(v["at"]) >= cut}
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"votes": keep(self.votes), "nonces": keep(self.nonces)}, f, sort_keys=True)
        os.replace(tmp, self.path)


# ---------------------------------------------------------------- rounds
def new_round(policy: Dict[str, Any], now: datetime, cache: Optional[ReplayCache] = None,
              rand: Callable[[int], bytes] = os.urandom) -> Dict[str, str]:
    nonce = rand(32).hex()
    rid = f"r16-{fmt_time(now).replace(':', '').replace('-', '')}-{nonce[:12]}"
    r = {"round_id": rid, "nonce": nonce, "issued_at": fmt_time(now),
         "expires_at": fmt_time(now + timedelta(seconds=int(policy["round_ttl_s"])))}
    if cache is not None:
        cache.record_nonce(nonce, rid, now)
    return r


# ---------------------------------------------------------------- validation
def validate_policy(policy: Dict[str, Any]) -> None:
    if policy.get("schema") != POLICY_SCHEMA:
        raise QuorumError("policy schema")
    ws = policy.get("witnesses") or []
    ids = [w["witness_id"] for w in ws]
    if len(set(ids)) != len(ids):
        raise QuorumError("duplicate witness_id in policy")
    k = policy.get("k")
    if not isinstance(k, int) or k < 2 or k > len(ws):
        raise QuorumError("k must be an int with 2 <= k <= n")
    if sum(1 for w in ws if w["required"]) > k:
        raise QuorumError("more required witnesses than k")
    for w in ws:
        pub = base64.b64decode(w["public_key_b64"])
        if sha256_hex(pub) != w["key_id"]:
            raise QuorumError(f"key_id mismatch for {w['witness_id']}")
    if policy["min_distinct_domains"] > len({w["failure_domain"] for w in ws}):
        raise QuorumError("min_distinct_domains unreachable")


def validate_request(request: Dict[str, Any]) -> List[str]:
    errs = []
    if request.get("schema") != REQUEST_SCHEMA or request.get("generation") != 16:
        errs.append("request_not_v16")
        return errs
    rnd = request.get("round") or {}
    for f in ("round_id", "nonce", "issued_at", "expires_at"):
        if f not in rnd:
            errs.append(f"round_missing:{f}")
    if errs:
        return errs
    q = request.get("quote") or {}
    if q.get("qualifying_data") != quote_qualifying_data(rnd["nonce"]):
        errs.append("quote_not_bound_to_round_nonce")
    vals = ((request.get("pcrs") or {}).get("values") or {})
    missing = [p for p in REQUIRED_PCRS if p not in vals]
    if missing:
        errs.append("pcrs_missing:" + ",".join(missing))
    pol = request.get("policy") or {}
    for f in ("quorum_policy_sha256", "tier"):
        if f not in pol:
            errs.append(f"policy_missing:{f}")
    return errs


def _vote_shape(v: Any) -> Optional[str]:
    if not isinstance(v, dict):
        return "vote_not_object"
    keys = set(v)
    if not VOTE_FIELDS <= keys:
        return "vote_missing:" + ",".join(sorted(VOTE_FIELDS - keys))
    if keys - VOTE_FIELDS - VOTE_OPTIONAL:
        return "vote_unknown_fields:" + ",".join(sorted(keys - VOTE_FIELDS - VOTE_OPTIONAL))
    if v["schema"] != VOTE_SCHEMA:
        return "vote_schema"
    if v["decision"] not in ("approve", "reject", "abstain"):
        return "vote_decision"
    if not isinstance(v["checks"], list) or not v["checks"]:
        return "vote_checks"
    if not isinstance(v["seq"], int) or isinstance(v["seq"], bool) or v["seq"] < 0:
        return "vote_seq"
    if v["decision"] == "approve" and any(c.get("result") == "fail" for c in v["checks"]):
        return "approve_with_failed_check"
    return None


# ---------------------------------------------------------------- grading
def grade_quorum(request: Dict[str, Any], votes: Iterable[Dict[str, Any]], policy: Dict[str, Any], now: datetime,
                 cache: Optional[ReplayCache] = None, verifiers: Optional[Dict[str, Verifier]] = None,
                 allow_test_schemes: bool = False) -> Dict[str, Any]:
    validate_policy(policy)
    psha = policy_sha256(policy)
    vers = dict(default_verifiers(allow_test_schemes))
    if verifiers:
        vers.update(verifiers)
    if not allow_test_schemes:
        for s in TEST_SCHEMES:
            vers.pop(s, None)
    rdig = request_digest(request) if isinstance(request, dict) else None
    cert: Dict[str, Any] = {"schema": CERT_SCHEMA, "request_digest": rdig, "policy_sha256": psha,
                            "policy_id": policy["policy_id"], "tier": policy["tier"], "k": policy["k"],
                            "n": len(policy["witnesses"]), "graded_at": fmt_time(now), "approvals": [], "rejects": [],
                            "abstains": [], "invalid": [], "equivocating": [], "counted_votes": [],
                            "distinct_domains": [], "missing_required": [], "anchor_required": bool(policy["require_rekor"]),
                            "reasons": []}
    errs = validate_request(request)
    if not errs:
        if request["policy"]["quorum_policy_sha256"] != psha:
            errs.append("request_policy_sha_mismatch")
        if request["policy"]["tier"] != policy["tier"]:
            errs.append("request_tier_mismatch")
    if errs:
        cert.update(outcome="invalid_request", reasons=errs)
        return _seal(cert)
    rnd = request["round"]
    cert["round_id"], cert["nonce"] = rnd["round_id"], rnd["nonce"]
    skew = timedelta(seconds=int(policy["max_clock_skew_s"]))
    r_iss, r_exp = parse_time(rnd["issued_at"]), parse_time(rnd["expires_at"])
    if (r_exp - r_iss).total_seconds() > policy["round_ttl_s"]:
        cert.update(outcome="invalid_request", reasons=["round_ttl_exceeds_policy"])
        return _seal(cert)
    if cache is not None:
        prev = cache.nonce_round(rnd["nonce"])
        if prev is not None and prev != rnd["round_id"]:
            cert.update(outcome="invalid_request", reasons=["round_nonce_reused"])
            return _seal(cert)
    enrolled = {w["witness_id"]: w for w in policy["witnesses"]}
    valid: Dict[str, List[Dict[str, Any]]] = {}

    def bad(v: Any, reason: str) -> None:
        wid = v.get("witness_id") if isinstance(v, dict) else None
        cert["invalid"].append({"witness_id": wid, "reason": reason})

    for v in votes:
        why = _vote_shape(v)
        if why:
            bad(v, why); continue
        w = enrolled.get(v["witness_id"])
        if w is None:
            bad(v, "unknown_witness"); continue
        if v["key_id"] != w["key_id"]:
            bad(v, "key_id_mismatch"); continue
        if v["sig_scheme"] != w["sig_scheme"] or v["witness_class"] != w["witness_class"]:
            bad(v, "scheme_or_class_mismatch"); continue
        if v["round_id"] != rnd["round_id"] or v["nonce"] != rnd["nonce"]:
            bad(v, "round_mismatch"); continue
        if v["request_digest"] != rdig:
            bad(v, "request_digest_mismatch"); continue
        if v["quorum_policy_sha256"] != psha or v["tier"] != policy["tier"]:
            bad(v, "policy_mismatch"); continue
        try:
            iss, exp = parse_time(v["issued_at"]), parse_time(v["expires_at"])
            not_after = parse_time(w["not_after"])
        except QuorumError as e:
            bad(v, f"bad_time:{e}"); continue
        if exp <= iss or (exp - iss).total_seconds() > policy["max_vote_ttl_s"]:
            bad(v, "vote_ttl"); continue
        if iss < r_iss - skew or iss > r_exp + skew:
            bad(v, "issued_outside_round"); continue
        if now > exp + skew:
            bad(v, "vote_expired"); continue
        if iss > now + skew:
            bad(v, "vote_from_future"); continue
        if iss > not_after:
            bad(v, "witness_key_expired"); continue
        fn = vers.get(v["sig_scheme"])
        if fn is None:
            bad(v, f"scheme_unavailable:{v['sig_scheme']}"); continue
        try:
            ok = fn(base64.b64decode(w["public_key_b64"]), vote_signing_bytes(v), base64.b64decode(v["signature"], validate=True))
        except Exception as e:  # noqa: BLE001 - any verifier failure is a bad signature
            ok = False
        if not ok:
            bad(v, "bad_signature"); continue
        valid.setdefault(v["witness_id"], []).append(v)

    counted: Dict[str, Dict[str, Any]] = {}
    for wid, vs in valid.items():
        shas = {vote_sha256(x) for x in vs}
        prior = cache.seen_vote(wid, rnd["round_id"]) if cache is not None else None
        if prior is not None:
            shas.add(prior)
        if len(shas) > 1:
            cert["equivocating"].append(wid); continue
        counted[wid] = vs[0]
    for wid, v in sorted(counted.items()):
        sha = vote_sha256(v)
        if cache is not None:
            cache.record_vote(wid, rnd["round_id"], sha, now)
        cert["counted_votes"].append({"witness_id": wid, "decision": v["decision"], "vote_sha256": sha, "seq": v["seq"]})
        {"approve": cert["approvals"], "reject": cert["rejects"], "abstain": cert["abstains"]}[v["decision"]].append(wid)
    if cache is not None:
        cache.record_nonce(rnd["nonce"], rnd["round_id"], now)

    doms = sorted({enrolled[w]["failure_domain"] for w in cert["approvals"]})
    cert["distinct_domains"] = doms
    cert["missing_required"] = sorted(w["witness_id"] for w in policy["witnesses"]
                                      if w["required"] and w["witness_id"] not in cert["approvals"])
    if cert["rejects"] and policy["reject_veto"]:
        cert["outcome"] = "contested"; cert["reasons"].append("reject_veto:" + ",".join(cert["rejects"]))
    elif len(cert["approvals"]) < policy["k"]:
        cert["outcome"] = "insufficient"; cert["reasons"].append(f"approvals {len(cert['approvals'])} < k {policy['k']}")
    elif cert["missing_required"]:
        cert["outcome"] = "insufficient"; cert["reasons"].append("missing_required:" + ",".join(cert["missing_required"]))
    elif len(doms) < policy["min_distinct_domains"]:
        cert["outcome"] = "insufficient"; cert["reasons"].append("too_few_domains")
    else:
        cert["outcome"] = "green"
    if cert["equivocating"]:
        cert["reasons"].append("equivocation:" + ",".join(cert["equivocating"]))
    return _seal(cert)


def _seal(cert: Dict[str, Any]) -> Dict[str, Any]:
    cert["certificate_digest"] = sha256_hex(CERT_DOMAIN + canonical({k: v for k, v in cert.items() if k != "certificate_digest"}))
    return cert


def gen15_projection(request: Dict[str, Any]) -> Dict[str, Any]:
    """The gen15 request_digest inputs, recoverable from a v16 request (subset), for shadow-mode comparison."""
    lv = request["local_verdict"]
    return {"manifest_id": request["manifest"]["manifest_id"], "manifest_digest": request["manifest"]["manifest_digest"],
            "attestation_timestamp": request["attestation_timestamp"], "ok": lv["ok"],
            "production_ready": lv["production_ready"], "failures": lv["failures"]}
