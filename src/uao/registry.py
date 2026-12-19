"""Capability registry with v0.4 counting rules, optionally durable."""

from __future__ import annotations

import os
import threading
from collections import Counter
from typing import Any

from .errors import RegistryError
from .models import (
    CapabilityClaim,
    Component,
    ComponentKind,
    CredentialRef,
    Deployment,
    Endpoint,
    LifecycleState,
    Provider,
)


class CapabilityRegistry:
    def __init__(self, store: Any | None = None) -> None:
        self.store = store
        self._lock = threading.RLock()
        self.providers: dict[str, Provider] = {}
        self.components: dict[tuple[str, str], Component] = {}
        self.deployments: dict[str, Deployment] = {}
        self.endpoints: dict[str, Endpoint] = {}
        self.claims: dict[str, CapabilityClaim] = {}
        self.credential_refs: dict[str, CredentialRef] = {}
        if store is not None:
            for provider in store.load_providers():
                self.providers[provider.id] = provider
            for component in store.load_components():
                self.components[component.registry_key] = component
            for deployment in store.load_deployments():
                self.deployments[deployment.id] = deployment
            for endpoint in store.load_endpoints():
                self.endpoints[endpoint.id] = endpoint
            for claim in store.load_claims():
                self.claims[claim.id] = claim
            for credential in store.load_credential_refs():
                self.credential_refs[credential.id] = credential

    def add_provider(self, provider: Provider) -> Provider:
        with self._lock:
            if provider.id in self.providers:
                raise RegistryError(f"provider already registered: {provider.id}")
            if self.store is not None:
                insert = getattr(self.store, "insert_provider", None)
                if insert is not None:
                    insert(provider)
                else:
                    self.store.save_provider(provider)
            self.providers[provider.id] = provider
            return provider

    def register(self, component: Component) -> Component:
        with self._lock:
            if component.registry_key in self.components:
                raise RegistryError(
                    f"component already registered: {component.id}@{component.version}"
                )
            if self.store is not None:
                # Insert-only: a second writer/process must not silently
                # overwrite an existing component version.
                insert = getattr(self.store, "insert_component", None)
                if insert is not None:
                    insert(component)
                else:
                    self.store.save_component(component)
            self.components[component.registry_key] = component
            return component

    def get(self, component_id: str, version: str | None = None) -> Component | None:
        with self._lock:
            if version is not None:
                return self.components.get((component_id, version))
            matches = [c for (cid, _), c in self.components.items() if cid == component_id]
            if len(matches) > 1:
                raise RegistryError(f"ambiguous component id {component_id}; specify version")
            return matches[0] if matches else None

    def transition(
        self,
        component_id: str,
        target: LifecycleState,
        *,
        actor: str,
        reason: str = "",
        version: str | None = None,
        _via_inbox_gate: bool = False,
    ) -> Component:
        with self._lock:
            component = self.get(component_id, version)
            if component is None:
                raise RegistryError(f"unknown component: {component_id}")
            if component.manifest and not _via_inbox_gate:
                raise RegistryError(
                    "inbox components may only transition through the "
                    "governed inbox gates (inspect/test/approve/enable)"
                )
            if not str(actor).strip():
                raise RegistryError("transition actor is required")
            previous_state = component.state
            previous_history = list(component.history)
            previous_events = list(component.lifecycle_events)
            component.transition(target, actor=actor, reason=reason)
            if self.store is not None:
                try:
                    self.store.save_component(component)
                except Exception:
                    component.state = previous_state
                    component.history = previous_history
                    component.lifecycle_events = previous_events
                    raise
            return component

    def promote_to_enabled(self, component_id: str, *, actor: str, version: str | None = None) -> Component:
        """Walk every lifecycle gate in order; used only for trusted local demo parts."""
        with self._lock:
            return self._promote_locked(component_id, actor=actor, version=version)

    def _promote_locked(
        self, component_id: str, *, actor: str, version: str | None = None
    ) -> Component:
        component = self.get(component_id, version)
        if component is None:
            raise RegistryError(f"unknown component: {component_id}")
        if component.manifest:
            raise RegistryError(
                "promote_to_enabled is only for trusted local components "
                "without an inbox manifest; inbox components must pass "
                "inspect/test/approve/enable gates"
            )
        if not str(actor).strip():
            raise RegistryError("promote actor is required")
        # Single-actor promotion is a bootstrap/test path only (P3):
        # production components pass inbox gates with signed actors.
        # The actor label must honestly say so.
        if os.environ.get("UAO_TEST_ONLY") != "1" and not str(actor).startswith(
            ("simulated-", "local-bootstrap", "bootstrap:")
        ):
            raise RegistryError(
                "promote_to_enabled requires a labelled bootstrap actor "
                "or UAO_TEST_ONLY=1; use inbox gates with signed actors"
            )
        chain = [
            LifecycleState.DISCOVERED,
            LifecycleState.QUARANTINED,
            LifecycleState.INSPECTED,
            LifecycleState.TESTED,
            LifecycleState.APPROVED,
            LifecycleState.ENABLED,
        ]
        if component.state not in chain:
            raise RegistryError(f"cannot promote component from {component.state.value}")
        previous_state = component.state
        previous_history = list(component.history)
        previous_events = list(component.lifecycle_events)
        for target in chain[chain.index(component.state) + 1 :]:
            component.transition(target, actor=actor, reason="local walking skeleton gate")
        if self.store is not None and component.state is not previous_state:
            try:
                self.store.save_component(component)
            except Exception:
                component.state = previous_state
                component.history = previous_history
                component.lifecycle_events = previous_events
                raise
        return component

    def add_deployment(self, deployment: Deployment) -> Deployment:
        with self._lock:
            if deployment.id in self.deployments:
                raise RegistryError(f"deployment already registered: {deployment.id}")
            if (deployment.component_id, deployment.component_version) not in self.components:
                raise RegistryError("deployment references an unregistered component version")
            if self.store is not None:
                insert = getattr(self.store, "insert_deployment", None)
                insert(deployment) if insert else self.store.save_deployment(deployment)
            self.deployments[deployment.id] = deployment
            return deployment

    def add_endpoint(self, endpoint: Endpoint) -> Endpoint:
        with self._lock:
            if endpoint.id in self.endpoints:
                raise RegistryError(f"endpoint already registered: {endpoint.id}")
            if endpoint.deployment_id not in self.deployments:
                raise RegistryError("endpoint references an unknown deployment")
            if self.store is not None:
                insert = getattr(self.store, "insert_endpoint", None)
                insert(endpoint) if insert else self.store.save_endpoint(endpoint)
            self.endpoints[endpoint.id] = endpoint
            return endpoint

    def add_claim(self, claim: CapabilityClaim) -> CapabilityClaim:
        with self._lock:
            if claim.id in self.claims:
                raise RegistryError(f"capability claim already registered: {claim.id}")
            component = self.get(claim.component_id, claim.component_version)
            if component is None or component.operation(claim.operation_id) is None:
                raise RegistryError("capability claim references an unknown operation")
            if self.store is not None:
                insert = getattr(self.store, "insert_claim", None)
                insert(claim) if insert else self.store.save_claim(claim)
            self.claims[claim.id] = claim
            return claim

    def add_credential_ref(self, credential: CredentialRef) -> CredentialRef:
        with self._lock:
            if credential.id in self.credential_refs:
                raise RegistryError(f"credential ref already registered: {credential.id}")
            if self.store is not None:
                insert = getattr(self.store, "insert_credential_ref", None)
                insert(credential) if insert else self.store.save_credential_ref(credential)
            self.credential_refs[credential.id] = credential
            return credential

    def counts(self) -> dict[str, object]:
        with self._lock:
            return self._counts_locked()

    def _counts_locked(self) -> dict[str, object]:
        by_kind = Counter(component.kind.value for component in self.components.values())
        by_state = Counter(component.state.value for component in self.components.values())
        operations = sum(len(component.operations) for component in self.components.values())
        return {
            # The headline counts: components only, by exact version.
            "agents": by_kind.get(ComponentKind.AGENT.value, 0),
            "tools": by_kind.get(ComponentKind.TOOL.value, 0),
            "components": len(self.components),
            "components_by_kind": dict(sorted(by_kind.items())),
            "components_by_state": dict(sorted(by_state.items())),
            # Reported separately; never folded into agents/tools.
            "deployments": len(self.deployments),
            "endpoints": len(self.endpoints),
            "operations": operations,
            "capability_claims": len(self.claims),
            "credential_refs": len(self.credential_refs),
            "adapters": by_kind.get(ComponentKind.ADAPTER.value, 0),
            "providers": len(self.providers),
        }

    def list_components(self) -> list[dict[str, object]]:
        with self._lock:
            return self._list_components_locked()

    def _list_components_locked(self) -> list[dict[str, object]]:
        return [
            {
                "id": c.id,
                "kind": c.kind.value,
                "name": c.name,
                "version": c.version,
                "state": c.state.value,
                "operations": [op.key for op in c.operations],
                "manifest_digest": c.manifest_digest,
                "submitted_by": c.submitted_by,
                "source_ref": c.source_ref,
                "allowed_next_states": [state.value for state in c.allowed_next_states],
                "lifecycle_events": list(c.lifecycle_events),
            }
            for c in sorted(self.components.values(), key=lambda c: (c.kind.value, c.id, c.version))
        ]
