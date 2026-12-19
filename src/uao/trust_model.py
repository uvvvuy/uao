"""Computed trust model (round 6 Q4, X3).

``trust_model`` is a claim about the *effective* humans in an
installation, so it is computed from the principal registry
(active, enrolled human/user principals per ``key_alg``) every
time it is reported -- never a constant in code.  The round-5
constant claimed Ed25519 humans even when every human was
still HMAC, which is exactly the false assurance X3 named.

- every effective human Ed25519 ->
  ``kernel_trusted_for_execution_humans_ed25519`` (the kernel
  holds only public keys and cannot forge a human signature;
  it remains trusted for execution);
- some Ed25519, some HMAC -> ``mixed_hmac_humans_present``
  with the HMAC count beside it;
- every effective human HMAC (or no effective human at all:
  a simulated/fresh state has no Ed25519 human to claim) ->
  ``kernel_fully_trusted_hmac``.

Release/gate checks are green only in the first case and
yellow in the other two.
"""

from __future__ import annotations

from typing import Any, Mapping

ED25519_MODEL = "kernel_trusted_for_execution_humans_ed25519"
MIXED_MODEL = "mixed_hmac_humans_present"
HMAC_MODEL = "kernel_fully_trusted_hmac"


def compute_trust_model(
        human_key_algs: Mapping[str, Any] | None) -> dict[str, Any]:
    """Trust model + counts from effective-human key algorithms."""
    algs = dict(human_key_algs or {})
    ed25519_humans = int(algs.get("ed25519-sshsig") or 0)
    hmac_humans = int(algs.get("hmac-sha256") or 0)
    if ed25519_humans and not hmac_humans:
        model = ED25519_MODEL
        detail = (
            "Every effective human signs Ed25519/SSHSIG outside "
            "the machine; the kernel holds only public keys and "
            "cannot forge a human signature. The kernel is still "
            "trusted for execution: a compromised kernel can "
            "execute, and external verification "
            "(uao audit verify-external) detects it afterwards.")
    elif ed25519_humans and hmac_humans:
        model = MIXED_MODEL
        detail = (
            f"{hmac_humans} effective human(s) still sign HMAC: "
            "the kernel holds their symmetric secrets and can "
            "forge their envelopes until they rotate to Ed25519 "
            "(uao identity rotate). Ed25519 humans cannot be "
            "forged; the kernel remains trusted for execution.")
    else:
        model = HMAC_MODEL
        detail = (
            "No effective human signs Ed25519 yet: human "
            "envelopes are HMAC under symmetric secrets the "
            "kernel also holds, so the kernel is fully trusted "
            "for human acts as well as execution until humans "
            "rotate to Ed25519 (uao identity rotate).")
    return {
        "trust_model": model,
        "trust_model_detail": detail,
        "hmac_humans": hmac_humans,
        "ed25519_humans": ed25519_humans,
        # Green only when every effective human is Ed25519.
        "trust_model_color": (
            "green" if model == ED25519_MODEL else "yellow"),
    }
