"""Build authorizations (plan 7): only the orchestrator issues them; a worker refuses to build without a valid one.

A record is the canonical JSON *body* plus an Ed25519 signature over its bytes. The authorization id is the SHA-256 of the body, so a
record is content-addressed (immutable by construction). The private key lives only with the orchestrator; workers hold the public key.
The body binds the exact repository, packaging commit, source digest, target environment, policy digest, dependency snapshot and the
digest of the preflight evidence that justified it.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import jsonschema
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .candidate import canonical
from .results import Result, load_schema

# gates that must have *run* (not merely not-failed) before anything is authorized: missing tests are not passes
REQUIRED_RULES = ("BLD-002", "DEP-001", "PKG-001", "PKG-006")
# BLD-001 (patch gate) is legitimately NOT_APPLICABLE for a package without a patch series; every other gate must have actually passed
MAY_BE_NOT_APPLICABLE = ("BLD-001",)
TTL = dt.timedelta(hours=48)
FMT = "%Y-%m-%dT%H:%M:%SZ"


class AuthorizationError(Exception):
    def __init__(self, code: str, msg: str):
        super().__init__(f"{code}: {msg}")
        self.code = code


def key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    k = Ed25519PrivateKey.generate()
    return k, k.public_key()


def load_private(path: Path) -> Ed25519PrivateKey:
    return serialization.load_pem_private_key(path.read_bytes(), password=None)          # type: ignore[return-value]


def load_public(path: Path) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(path.read_bytes())                          # type: ignore[return-value]


def write_keypair(priv: Ed25519PrivateKey, directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    pp, pu = directory / "private.pem", directory / "public.pem"
    pp.write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    pp.chmod(0o600)
    pu.write_bytes(priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return pp, pu


def _auth_schema() -> dict:
    """The authorization schema with its $ref to the candidate schema inlined: no dependency on a recent jsonschema (Ubuntu 24.04 ships 4.10)."""
    sch = load_schema("authorization.schema.json")
    sch["properties"]["candidate"] = load_schema("candidate.schema.json")
    return sch


def validate_body(body: dict) -> None:
    jsonschema.Draft202012Validator(_auth_schema()).validate(body)


def results_digest(results: list[Result]) -> str:
    """Digest of the preflight evidence (rule, status, target, summary): ties an authorization to what justified it."""
    return hashlib.sha256(canonical([[r.rule_id, r.status, r.target, r.summary] for r in results])).hexdigest()


def check_preflight(results: list[Result]) -> str | None:
    """None when the evidence supports authorization; otherwise the reason it does not."""
    bad = [r for r in results if r.status in ("FAIL", "REVIEW", "INFRA_ERROR")]
    if bad:
        return f"preflight not clean: {bad[0].rule_id} {bad[0].status} ({bad[0].summary[:80]})"
    ran = {r.rule_id for r in results if r.status in ("PASS", "INFO")}
    ran |= {r.rule_id for r in results if r.status == "NOT_APPLICABLE" and r.rule_id in MAY_BE_NOT_APPLICABLE}
    missing = [r for r in (*MAY_BE_NOT_APPLICABLE, *REQUIRED_RULES) if r not in ran]
    return f"required gates did not run: {missing}" if missing else None


def issue(priv: Ed25519PrivateKey, *, repository: str, workflow: str, candidate: dict, candidate_id: str, build_environment: str,
          version: str, source: dict, dependency_snapshot: dict, results: list[Result], now: dt.datetime, ttl: dt.timedelta = TTL,
          issuer: str = "menta-ci-orchestrator") -> dict:
    reason = check_preflight(results)
    if reason:
        raise AuthorizationError("PREFLIGHT", reason)
    body = {"schema_version": 1, "issuer": issuer, "issued_at": now.strftime(FMT), "expires_at": (now + ttl).strftime(FMT),
            "repository": repository, "workflow": workflow, "candidate": candidate, "candidate_id": candidate_id,
            "build_environment": build_environment, "version": version, "source": source, "dependency_snapshot": dependency_snapshot,
            "preflight": {"verdict": "PASS", "results_digest": results_digest(results), "rules": sorted({r.rule_id for r in results})},
            "key_id": key_id(priv.public_key())}
    validate_body(body)
    raw = canonical(body)
    return {"authorization_id": hashlib.sha256(raw).hexdigest(), "body": body, "signature": base64.b64encode(priv.sign(raw)).decode()}


@dataclass(frozen=True)
class Expectation:
    """What the worker independently knows. Every field given is compared; none is taken from the record."""
    repository: str | None = None
    workflow: str | None = None
    packaging_commit: str | None = None
    source_sha256: str | None = None
    policy_digest: str | None = None
    target: str | None = None
    architecture: str | None = None
    candidate_id: str | None = None
    build_environment: str | None = None


def verify(record: dict, pub: Ed25519PublicKey, now: dt.datetime, expect: Expectation = Expectation()) -> dict:
    try:
        body, sig, aid = record["body"], base64.b64decode(record["signature"]), record["authorization_id"]
    except (KeyError, TypeError, ValueError) as e:
        raise AuthorizationError("MALFORMED", f"not an authorization record: {e}") from e
    raw = canonical(body)
    if hashlib.sha256(raw).hexdigest() != aid:
        raise AuthorizationError("ID", "authorization_id does not match the body (tampered)")
    if body.get("key_id") != key_id(pub):
        raise AuthorizationError("KEY", "signed by an unknown key")
    try:
        pub.verify(sig, raw)
    except InvalidSignature as e:
        raise AuthorizationError("SIGNATURE", "signature invalid") from e
    try:
        validate_body(body)
    except jsonschema.ValidationError as e:
        raise AuthorizationError("SCHEMA", e.message[:120]) from e
    if now >= dt.datetime.strptime(body["expires_at"], FMT).replace(tzinfo=dt.timezone.utc):
        raise AuthorizationError("EXPIRED", f"expired at {body['expires_at']}")
    if now < dt.datetime.strptime(body["issued_at"], FMT).replace(tzinfo=dt.timezone.utc) - dt.timedelta(minutes=5):
        raise AuthorizationError("FUTURE", "issued in the future")
    c = body["candidate"]
    checks = [("repository", expect.repository, body["repository"]), ("workflow", expect.workflow, body["workflow"]),
              ("packaging_commit", expect.packaging_commit, c["packaging_commit"]), ("source_sha256", expect.source_sha256, c["source_sha256"]),
              ("policy_digest", expect.policy_digest, c["policy_digest"]), ("target", expect.target, c["target"]),
              ("architecture", expect.architecture, c["architecture"]), ("candidate_id", expect.candidate_id, body["candidate_id"]),
              ("build_environment", expect.build_environment, body["build_environment"])]
    for name, want, got in checks:
        if want is not None and want != got:
            raise AuthorizationError("MISMATCH", f"{name}: worker has {want!r}, authorization binds {got!r}")
    if c["source_sha256"] != body["source"]["sha256"]:
        raise AuthorizationError("MISMATCH", "source digest differs between candidate and source section")
    return body


class AuthorizationStore:
    """Write-once store of records (stands in for the authenticated immutable store, plan 7)."""

    def __init__(self, root: Path):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)

    def put(self, record: dict) -> Path:
        p = self.root / f"{record['authorization_id']}.json"
        data = json.dumps(record, sort_keys=True, indent=1).encode()
        if p.exists():
            if p.read_bytes() != data:
                raise AuthorizationError("IMMUTABLE", f"refusing to overwrite authorization {record['authorization_id'][:12]}")
            return p
        tmp = p.with_suffix(".tmp")
        tmp.write_bytes(data)
        tmp.rename(p)
        p.chmod(0o444)
        return p

    def get(self, authorization_id: str) -> dict:
        return json.loads((self.root / f"{authorization_id}.json").read_text())
