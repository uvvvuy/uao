"""Explicit test-only support (Q6/R10).

Nothing here is importable from production code paths: simulated
systems are built with ``simulated=True`` components/approvers and
labelled as such.  ``promote_to_enabled`` lives only here; production
embedded components activate from the signed bootstrap document
(``uao.kernel.bootstrap``) and inbox components pass inbox gates.
"""

from __future__ import annotations

from typing import Any

from uao.kernel.bootstrap import activate_components


def promote_to_enabled(registry: Any, component_id: str, *,
                       actor: str = "simulated-test",
                       version: str | None = None) -> Any:
    """Test-only lifecycle walk for simulated components."""
    if not str(actor).startswith("simulated-"):
        raise ValueError(
            "test promote_to_enabled requires a simulated-* actor label")
    return activate_components(
        registry, component_id, actor=actor, version=version,
        reason="simulated test promotion (tests/_support.py)")


def simulated_kernel_client(*, registry: Any, gateway: Any, catalog: Any,
                            authority: Any, approvals: Any, audit: Any,
                            store: Any = None) -> Any:
    """In-process kernel client for simulated test systems (labelled).

    Production orchestrators use kernel.client.KernelClient against a
    kernel subprocess; tests build their gateway in-process and say so.
    """
    import types
    import warnings

    from uao.kernel_host import HostedSystem, InProcessKernelClient

    kernel = types.SimpleNamespace(
        registry=registry, gateway=gateway, authority=authority,
        approvals=approvals, audit=audit,
        principals=getattr(gateway, "principals", None),
        store=store, simulated=True)
    system = types.SimpleNamespace(catalog=catalog)
    host = HostedSystem("universal-reference", kernel, system, store)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return InProcessKernelClient(host)
