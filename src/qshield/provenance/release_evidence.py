"""Domain-separated signatures for QShield circuit release-gate evidence."""

from __future__ import annotations

import base64
from typing import Any

from qshield.provenance.manifest import (
    ProvenanceError,
    _algorithm_for_key,
    _canonical_json,
    _key_id_for_public_key,
    _load_crypto,
    _load_private_key,
)

_DOMAIN = b"qshield-release-gate-evidence-v1\0"


def _message(report: dict[str, Any]) -> bytes:
    return _DOMAIN + _canonical_json({key: value for key, value in report.items() if key != "signature"})


def sign_release_evidence(
    report: dict[str, Any], private_key_pem: bytes, *, passphrase: bytes | None = None
) -> dict[str, Any]:
    """Sign a release report without changing its semantic contents."""
    if report.get("spec_version") != "qshield-transform-report-v1" or "release_gate" not in report:
        raise ProvenanceError("expected a QShield release-gate report")
    if "signature" in report:
        raise ProvenanceError("release evidence is already signed")
    key = _load_private_key(private_key_pem, passphrase)
    algorithm = _algorithm_for_key(key)
    signed = dict(report)
    signed["signature"] = {
        "algorithm": algorithm,
        "key_id": _key_id_for_public_key(key.public_key(), algorithm),
        "value": base64.b64encode(key.sign(_message(report))).decode("ascii"),
        "purpose": "qshield-release-gate-evidence-v1",
    }
    return signed


def verify_release_evidence(report: dict[str, Any], public_key_pem: bytes) -> dict[str, str]:
    """Verify a report signature and return signer key metadata."""
    if report.get("spec_version") != "qshield-transform-report-v1" or "release_gate" not in report:
        raise ProvenanceError("expected a QShield release-gate report")
    signature = report.get("signature")
    if not isinstance(signature, dict) or signature.get("purpose") != "qshield-release-gate-evidence-v1":
        raise ProvenanceError("release evidence has no supported signature")
    serialization, *_ = _load_crypto()
    try:
        public_key = serialization.load_pem_public_key(public_key_pem)
    except (ValueError, TypeError) as exc:
        raise ProvenanceError(f"could not load public key: {exc}") from exc
    algorithm = _algorithm_for_key(public_key)
    if signature.get("algorithm") != algorithm:
        raise ProvenanceError("signature algorithm does not match the supplied public key")
    key_id = _key_id_for_public_key(public_key, algorithm)
    if signature.get("key_id") != key_id:
        raise ProvenanceError("public key does not match the report signer key_id")
    try:
        value = base64.b64decode(signature.get("value", ""), validate=True)
        public_key.verify(value, _message(report))
    except Exception as exc:
        raise ProvenanceError("release evidence signature is invalid") from exc
    return {"algorithm": algorithm, "key_id": key_id}
