"""In-memory capability registry with v0.4 counting rules."""

from __future__ import annotations

from collections import Counter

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
    def __init__(self) -> None:
        self.providers: dict[str, Provider] = {}
        self.components: dict[tuple[str, str], Component] = {}
        self.deployments: dict[str, Deployment] = {}
        self.endpoints: dict[str, Endpoint] = {}
        self.claims: dict[str, CapabilityClaim] = {}
        self.credential_refs: dict[str, CredentialRef] = {}

    def add_provider(self, provider: Provider) -> Provider:
        self.providers[provider.id] = provider
        return provider

    def register(self, component: Component) -> Component:
        if component.registry_key in self.components:
            raise RegistryError(
                f"component already registered: {component.id}@{component.version}"
            )
        self.components[component.registry_key] = component
        return component

    def get(self, component_id: str, version: str | None = None) -> Component | None:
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
    ) -> Component:
        component = self.get(component_id, version)
        if component is None:
            raise RegistryError(f"unknown component: {component_id}")
        component.transition(target, actor=actor, reason=reason)
        return component

    def promote_to_enabled(self, component_id: str, *, actor: str, version: str | None = None) -> Component:
        """Walk every lifecycle gate in order; used only for trusted local demo parts."""
        component = self.get(component_id, version)
        if component is None:
            raise RegistryError(f"unknown component: {component_id}")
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
        for target in chain[chain.index(component.state) + 1 :]:
            component.transition(target, actor=actor, reason="local walking skeleton gate")
        return component

    def add_deployment(self, deployment: Deployment) -> Deployment:
        if (deployment.component_id, deployment.component_version) not in self.components:
            raise RegistryError("deployment references an unregistered component version")
        self.deployments[deployment.id] = deployment
        return deployment

    def add_endpoint(self, endpoint: Endpoint) -> Endpoint:
        if endpoint.deployment_id not in self.deployments:
            raise RegistryError("endpoint references an unknown deployment")
        self.endpoints[endpoint.id] = endpoint
        return endpoint

    def add_claim(self, claim: CapabilityClaim) -> CapabilityClaim:
        component = self.get(claim.component_id, claim.component_version)
        if component is None or component.operation(claim.operation_id) is None:
            raise RegistryError("capability claim references an unknown operation")
        self.claims[claim.id] = claim
        return claim

    def add_credential_ref(self, credential: CredentialRef) -> CredentialRef:
        self.credential_refs[credential.id] = credential
        return credential

    def counts(self) -> dict[str, object]:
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
        return [
            {
                "id": c.id,
                "kind": c.kind.value,
                "name": c.name,
                "version": c.version,
                "state": c.state.value,
                "operations": [op.key for op in c.operations],
                "manifest_digest": c.manifest_digest,
            }
            for c in sorted(self.components.values(), key=lambda c: (c.kind.value, c.id, c.version))
        ]
