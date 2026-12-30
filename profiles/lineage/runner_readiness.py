"""Bind a live runner's observation to a delivered Lineage activation.

The controller owns the nonce and the observer. The latter must obtain model
identity and revision from the authenticated runner serving the request.
"""
import hashlib
import re

from lineage import Rejected, _kept, fingerprint


def readiness_request(binding, nonce):
    """Return UTF-8 request bytes for this particular delivered activation."""
    if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{32,64}", nonce):
        raise ValueError("use a fresh cryptographically random probe nonce")
    challenge = fingerprint(["readiness/v1", binding, nonce])
    return f"READY {challenge[:20]}\nBinding {fingerprint(binding)}\n".encode("ascii")


def confirm_runner(binding, nonce, observe):
    """Validate metadata and a challenge echo returned by a trusted observer."""
    request = readiness_request(binding, nonce)
    digest = hashlib.sha256(request).hexdigest()
    echo = request.decode("ascii").splitlines()[0]
    receipt = observe(digest)
    if receipt is None:
        return None
    kept = _kept(receipt)
    receipt = kept and kept[0]
    selection = binding["activation"]
    if (not isinstance(receipt, dict) or not isinstance(receipt.get("call_id"), str)
            or not receipt["call_id"].strip() or receipt.get("input_sha256") != digest
            or receipt.get("echo") != echo or None in (selection["model"], selection["model_version"])
            or receipt.get("model") != selection["model"]
            or receipt.get("model_version") != selection["model_version"]):
        raise Rejected("RUNNER_RECEIPT_MISMATCH")
    return {"id": fingerprint(["runner.readiness.v1", receipt]),
            "status": "READY", "actor": binding["actor"],
            "binding_sha256": fingerprint(binding), "model": receipt["model"],
            "model_version": receipt["model_version"], "call_id": receipt["call_id"],
            "input_sha256": digest}
