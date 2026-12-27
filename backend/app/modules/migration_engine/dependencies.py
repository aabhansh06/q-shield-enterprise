"""Evidence-backed cryptographic dependency graph and migration sequencing analyzer."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from typing import Any
from uuid import UUID

from app.domain.types import PrimitiveRole, RiskSeverity
from app.modules.discovery import CryptoAssetType, DiscoveredAsset
from app.modules.migration_engine.contracts import (
    BlockerCategory,
    DependencyEdgeType,
    DependencyNodeKind,
    MigrationBlockerRecord,
    MigrationDependencyEdge,
    MigrationDependencyGraph,
    MigrationDependencyNode,
)

_KEY_EXCHANGE_ROLES: frozenset[PrimitiveRole] = frozenset(
    {
        PrimitiveRole.KEM,
        PrimitiveRole.KEY_AGREEMENT,
        PrimitiveRole.HYBRID_KEY_AGREEMENT,
        PrimitiveRole.KEY_TRANSPORT,
    }
)


class MigrationDependencyAnalyzer:
    """Constructs an explicit, tenant-scoped dependency graph without guesswork."""

    def analyze(
        self,
        *,
        snapshot_id: UUID,
        assets: Sequence[DiscoveredAsset],
        cbom_document: dict[str, Any] | None = None,
    ) -> tuple[MigrationDependencyGraph, tuple[MigrationBlockerRecord, ...]]:
        """Extract nodes, explicit edges, shared components, ambiguities, and wave order."""
        nodes: dict[str, MigrationDependencyNode] = {}
        edges_map: dict[tuple[str, str, DependencyEdgeType], MigrationDependencyEdge] = {}
        ambiguities: list[str] = []
        blockers: list[MigrationBlockerRecord] = []
        bom_ref_to_node_id: dict[str, str] = {}
        bom_ref_duplicates: set[str] = set()

        # 1. Materialize asset nodes and explicit CBOM/workload/provider/KMS metadata nodes
        tls_kem_by_location: dict[str, list[str]] = {}
        tls_aead_by_location: dict[str, list[str]] = {}
        cert_by_subject: dict[str, list[str]] = {}

        for asset in sorted(assets, key=lambda a: (a.source_location, str(a.asset_id))):
            node_id = f"asset:{asset.asset_id}"
            node_kind = self._classify_asset_node_kind(asset)
            raw_bom_ref = asset.evidence_metadata.get("bom_ref")
            bom_ref = (
                raw_bom_ref.strip()
                if isinstance(raw_bom_ref, str) and raw_bom_ref.strip()
                else None
            )
            if bom_ref is not None:
                if bom_ref in bom_ref_to_node_id:
                    bom_ref_duplicates.add(bom_ref)
                else:
                    bom_ref_to_node_id[bom_ref] = node_id

            nodes[node_id] = MigrationDependencyNode(
                node_id=node_id,
                node_kind=node_kind,
                label=f"{asset.normalized_algorithm} ({asset.source_location})",
                asset_id=asset.asset_id,
                bom_ref=bom_ref,
                normalized_algorithm=asset.normalized_algorithm,
                primitive_role=asset.primitive_role,
                readiness=asset.readiness,
                source_location=asset.source_location,
            )

            # Link explicit workload_refs without assuming bare filenames are equivalent
            raw_workloads = asset.evidence_metadata.get("workload_refs")
            if isinstance(raw_workloads, list):
                for raw_wref in raw_workloads:
                    if isinstance(raw_wref, str) and raw_wref.strip():
                        wref = raw_wref.strip()
                        wnode_id = f"workload:{wref}"
                        if wnode_id not in nodes:
                            nodes[wnode_id] = MigrationDependencyNode(
                                node_id=wnode_id,
                                node_kind=DependencyNodeKind.APPLICATION_WORKLOAD,
                                label=wref,
                                bom_ref=wref,
                            )
                        self._add_edge(
                            edges_map,
                            source_node_id=wnode_id,
                            target_node_id=node_id,
                            edge_type=DependencyEdgeType.WORKLOAD_OWNERSHIP,
                            evidence_basis=f"asset.evidence_metadata.workload_refs -> '{wref}'",
                        )

            # Link explicit TLS exact-location configuration node + key exchange <-> cipher pairing
            if asset.source_type == "tls_config":
                tls_node_id = f"tls_config:{asset.source_location}"
                if tls_node_id not in nodes:
                    nodes[tls_node_id] = MigrationDependencyNode(
                        node_id=tls_node_id,
                        node_kind=DependencyNodeKind.TLS_CONFIGURATION,
                        label=asset.source_location,
                        source_location=asset.source_location,
                    )
                self._add_edge(
                    edges_map,
                    source_node_id=tls_node_id,
                    target_node_id=node_id,
                    edge_type=DependencyEdgeType.WORKLOAD_OWNERSHIP,
                    evidence_basis=f"tls_config exact source_location '{asset.source_location}'",
                )
                if asset.primitive_role in _KEY_EXCHANGE_ROLES:
                    tls_kem_by_location.setdefault(asset.source_location, []).append(node_id)
                elif asset.primitive_role == PrimitiveRole.SYMMETRIC_AEAD:
                    tls_aead_by_location.setdefault(asset.source_location, []).append(node_id)

            # Explicit provider node
            if asset.provider_name:
                prov_label = (
                    f"{asset.provider_name} {asset.provider_version}".strip()
                    if asset.provider_version
                    else asset.provider_name
                )
                prov_id = f"provider:{prov_label.lower()}"
                if prov_id not in nodes:
                    nodes[prov_id] = MigrationDependencyNode(
                        node_id=prov_id,
                        node_kind=DependencyNodeKind.CRYPTOGRAPHIC_LIBRARY,
                        label=prov_label,
                    )
                self._add_edge(
                    edges_map,
                    source_node_id=node_id,
                    target_node_id=prov_id,
                    edge_type=DependencyEdgeType.LIBRARY_RUNTIME_CONTEXT,
                    evidence_basis=f"Observed provider metadata '{prov_label}'",
                )

            # Explicit KMS node when attested in metadata
            kms_ref = asset.evidence_metadata.get("kms_key_ref") or asset.evidence_metadata.get(
                "kms_provider"
            )
            if isinstance(kms_ref, str) and kms_ref.strip():
                clean_kms = kms_ref.strip()
                kms_id = f"kms:{clean_kms}"
                if kms_id not in nodes:
                    nodes[kms_id] = MigrationDependencyNode(
                        node_id=kms_id,
                        node_kind=DependencyNodeKind.KEY_MANAGEMENT_SYSTEM,
                        label=clean_kms,
                    )
                self._add_edge(
                    edges_map,
                    source_node_id=node_id,
                    target_node_id=kms_id,
                    edge_type=DependencyEdgeType.KMS_KEY_CUSTODY,
                    evidence_basis=f"Explicit KMS reference '{clean_kms}'",
                )

            if asset.asset_type == CryptoAssetType.CERTIFICATE and asset.cert_subject:
                cert_by_subject.setdefault(asset.cert_subject.strip(), []).append(node_id)

        # Duplicate CBOM bom-ref ambiguity
        for dup_ref in sorted(bom_ref_duplicates):
            msg = (
                f"Multiple discovered assets share bom_ref '{dup_ref}', "
                "making CBOM links ambiguous."
            )
            ambiguities.append(msg)
            blockers.append(
                MigrationBlockerRecord(
                    blocker_key=f"ambiguous_bom_ref:{dup_ref[:96]}",
                    category=BlockerCategory.AMBIGUOUS_DEPENDENCY,
                    severity=RiskSeverity.MEDIUM,
                    title=f"Ambiguous CBOM bom-ref '{dup_ref}'",
                    description=msg,
                    resolution_criteria=(
                        "Ensure unique CycloneDX bom-ref identifiers across components in CBOM."
                    ),
                    evidence_refs=(f"bom_ref:{dup_ref}",),
                )
            )

        # 2. Exact-location TLS AEAD -> key-exchange dependencies (PQC-3)
        for loc, aead_nodes in tls_aead_by_location.items():
            kem_nodes = tls_kem_by_location.get(loc, [])
            for aead_id in aead_nodes:
                for kem_id in kem_nodes:
                    self._add_edge(
                        edges_map,
                        source_node_id=aead_id,
                        target_node_id=kem_id,
                        edge_type=DependencyEdgeType.TLS_CIPHER_KEY_EXCHANGE_CHAIN,
                        evidence_basis=f"Co-located TLS config cipher/KEM chain at '{loc}'",
                    )

        # 3. Unambiguous X.509 issuer certificate chains (subject == issuer within snapshot)
        for asset in assets:
            if asset.asset_type == CryptoAssetType.CERTIFICATE and asset.cert_issuer:
                issuer_str = asset.cert_issuer.strip()
                if issuer_str == (asset.cert_subject or "").strip():
                    continue  # Self-signed leaf/root; no external edge needed
                candidates = cert_by_subject.get(issuer_str, [])
                if len(candidates) == 1:
                    self._add_edge(
                        edges_map,
                        source_node_id=f"asset:{asset.asset_id}",
                        target_node_id=candidates[0],
                        edge_type=DependencyEdgeType.CERTIFICATE_SIGNING_CHAIN,
                        evidence_basis=f"Matched certificate issuer subject '{issuer_str[:120]}'",
                    )
                elif len(candidates) > 1:
                    ambiguities.append(
                        f"Certificate '{asset.source_location}' issuer matched multiple "
                        f"certificates ({len(candidates)}) in snapshot; chain marked ambiguous."
                    )

        # 4. Explicit CycloneDX 1.6 CBOM dependencies[] and provides[] edges
        if cbom_document:
            self._ingest_cbom_document_graph(
                cbom_document=cbom_document,
                nodes=nodes,
                edges_map=edges_map,
                bom_ref_to_node_id=bom_ref_to_node_id,
                bom_ref_duplicates=bom_ref_duplicates,
                ambiguities=ambiguities,
                blockers=blockers,
            )

        # 5. Compute shared components and topological migration wave order
        in_degree: dict[str, int] = {nid: 0 for nid in nodes}
        adj: dict[str, list[str]] = {nid: [] for nid in nodes}
        for edge in edges_map.values():
            if edge.source_node_id == edge.target_node_id:
                continue
            adj[edge.source_node_id].append(edge.target_node_id)
            in_degree[edge.target_node_id] = in_degree.get(edge.target_node_id, 0) + 1

        shared_ids = sorted(nid for nid, deg in in_degree.items() if deg >= 2)
        wave_map, seq, cycle_detected = self._topological_waves(nodes=nodes, adj=adj)
        if cycle_detected:
            ambiguities.append(
                "Dependency graph contains at least one cycle; topological sequence falls back to "
                "deterministic wave + priority ordering for cyclic nodes."
            )

        finalized_nodes = tuple(
            nodes[nid].model_copy(
                update={
                    "shared_component": nid in shared_ids,
                    "wave_order": wave_map.get(nid, 0),
                }
            )
            for nid in sorted(nodes.keys())
        )
        finalized_edges = tuple(
            edges_map[k] for k in sorted(edges_map.keys(), key=lambda x: (x[0], x[1], x[2].value))
        )
        graph = MigrationDependencyGraph(
            snapshot_id=snapshot_id,
            nodes=finalized_nodes,
            edges=finalized_edges,
            shared_node_ids=tuple(shared_ids),
            recommended_sequence=tuple(seq),
            cycle_detected=cycle_detected,
            ambiguities=tuple(dict.fromkeys(ambiguities)),
        )
        return graph, tuple(blockers)

    def _ingest_cbom_document_graph(
        self,
        *,
        cbom_document: dict[str, Any],
        nodes: dict[str, MigrationDependencyNode],
        edges_map: dict[tuple[str, str, DependencyEdgeType], MigrationDependencyEdge],
        bom_ref_to_node_id: dict[str, str],
        bom_ref_duplicates: set[str],
        ambiguities: list[str],
        blockers: list[MigrationBlockerRecord],
    ) -> None:
        # Register non-asset components & services so CycloneDX edges resolve cleanly.
        metadata = cbom_document.get("metadata")
        if isinstance(metadata, dict):
            meta_comp = metadata.get("component")
            if isinstance(meta_comp, dict):
                self._register_cbom_component_tree(meta_comp, nodes, bom_ref_to_node_id)
        for comp in cbom_document.get("components") or []:
            if isinstance(comp, dict):
                self._register_cbom_component_tree(comp, nodes, bom_ref_to_node_id)
        for svc in cbom_document.get("services") or []:
            if isinstance(svc, dict):
                bref = svc.get("bom-ref")
                if isinstance(bref, str) and bref.strip() and bref not in bom_ref_to_node_id:
                    nid = f"service:{bref}"
                    nodes[nid] = MigrationDependencyNode(
                        node_id=nid,
                        node_kind=DependencyNodeKind.SERVICE_COMPONENT,
                        label=str(svc.get("name") or bref)[:256],
                        bom_ref=bref,
                    )
                    bom_ref_to_node_id[bref] = nid

        for dep in cbom_document.get("dependencies") or []:
            if not isinstance(dep, dict):
                continue
            src_ref = dep.get("ref")
            if not isinstance(src_ref, str) or not src_ref.strip():
                continue
            src_id = bom_ref_to_node_id.get(src_ref)
            if src_id is None or src_ref in bom_ref_duplicates:
                ambiguities.append(f"CBOM dependency ref '{src_ref}' is unresolved or ambiguous.")
                continue
            for tgt_ref in dep.get("dependsOn") or []:
                if not isinstance(tgt_ref, str) or not tgt_ref.strip():
                    continue
                tgt_id = bom_ref_to_node_id.get(tgt_ref)
                if tgt_id is None or tgt_ref in bom_ref_duplicates:
                    msg = (
                        f"CBOM dependsOn reference '{tgt_ref}' from '{src_ref}' is unresolved "
                        "or duplicated."
                    )
                    ambiguities.append(msg)
                    blockers.append(
                        MigrationBlockerRecord(
                            blocker_key=f"unresolved_cbom_dep:{src_ref[:48]}->{tgt_ref[:48]}",
                            category=BlockerCategory.AMBIGUOUS_DEPENDENCY,
                            severity=RiskSeverity.MEDIUM,
                            title=f"Unresolved CBOM dependency '{tgt_ref}'",
                            description=msg,
                            resolution_criteria=(
                                "Reconcile CycloneDX dependencies[].dependsOn bom-ref entries."
                            ),
                            evidence_refs=(f"bom_ref:{src_ref}", f"bom_ref:{tgt_ref}"),
                        )
                    )
                    continue
                self._add_edge(
                    edges_map,
                    source_node_id=src_id,
                    target_node_id=tgt_id,
                    edge_type=DependencyEdgeType.CBOM_DEPENDENCY,
                    evidence_basis=(
                        f"CycloneDX dependencies[].dependsOn ('{src_ref}' -> '{tgt_ref}')"
                    ),
                )
            for prov_ref in dep.get("provides") or []:
                if not isinstance(prov_ref, str) or not prov_ref.strip():
                    continue
                prov_id = bom_ref_to_node_id.get(prov_ref)
                if prov_id is None or prov_ref in bom_ref_duplicates:
                    ambiguities.append(
                        f"CBOM provides reference '{prov_ref}' from '{src_ref}' is unresolved."
                    )
                    continue
                self._add_edge(
                    edges_map,
                    source_node_id=src_id,
                    target_node_id=prov_id,
                    edge_type=DependencyEdgeType.CBOM_PROVIDES,
                    evidence_basis=(
                        f"CycloneDX dependencies[].provides ('{src_ref}' -> '{prov_ref}')"
                    ),
                )

    def _register_cbom_component_tree(
        self,
        comp: dict[str, Any],
        nodes: dict[str, MigrationDependencyNode],
        bom_ref_to_node_id: dict[str, str],
    ) -> None:
        bref = comp.get("bom-ref")
        if isinstance(bref, str) and bref.strip() and bref not in bom_ref_to_node_id:
            ctype = str(comp.get("type") or "").lower()
            kind = (
                DependencyNodeKind.CRYPTOGRAPHIC_LIBRARY
                if ctype == "library"
                else DependencyNodeKind.APPLICATION_WORKLOAD
            )
            nid = f"cbom:{bref}"
            nodes[nid] = MigrationDependencyNode(
                node_id=nid,
                node_kind=kind,
                label=str(comp.get("name") or bref)[:256],
                bom_ref=bref,
            )
            bom_ref_to_node_id[bref] = nid
        for sub in comp.get("components") or []:
            if isinstance(sub, dict):
                self._register_cbom_component_tree(sub, nodes, bom_ref_to_node_id)

    @staticmethod
    def _classify_asset_node_kind(asset: DiscoveredAsset) -> DependencyNodeKind:
        if asset.asset_type == CryptoAssetType.CERTIFICATE:
            return DependencyNodeKind.CERTIFICATE_PKI
        if asset.asset_type == CryptoAssetType.LIBRARY:
            return DependencyNodeKind.CRYPTOGRAPHIC_LIBRARY
        if asset.asset_type == CryptoAssetType.PROTOCOL:
            return DependencyNodeKind.TLS_CONFIGURATION
        return DependencyNodeKind.ALGORITHM_PRIMITIVE

    @staticmethod
    def _add_edge(
        edges_map: dict[tuple[str, str, DependencyEdgeType], MigrationDependencyEdge],
        *,
        source_node_id: str,
        target_node_id: str,
        edge_type: DependencyEdgeType,
        evidence_basis: str,
        is_ambiguous: bool = False,
    ) -> None:
        key = (source_node_id, target_node_id, edge_type)
        if key not in edges_map:
            edges_map[key] = MigrationDependencyEdge(
                source_node_id=source_node_id,
                target_node_id=target_node_id,
                edge_type=edge_type,
                is_ambiguous=is_ambiguous,
                evidence_basis=evidence_basis[:512],
            )

    @staticmethod
    def _topological_waves(
        *,
        nodes: dict[str, MigrationDependencyNode],
        adj: dict[str, list[str]],
    ) -> tuple[dict[str, int], list[str], bool]:
        """Order dependencies so shared/foundation targets migrate before dependents."""
        # Reverse edges so foundational dependencies (targets) receive earlier wave numbers.
        rev_adj: dict[str, list[str]] = {nid: [] for nid in nodes}
        dep_count: dict[str, int] = {nid: 0 for nid in nodes}
        for src, targets in adj.items():
            for tgt in targets:
                if src != tgt:
                    rev_adj[tgt].append(src)
                    dep_count[src] += 1

        queue: deque[str] = deque(sorted(nid for nid, cnt in dep_count.items() if cnt == 0))
        wave: dict[str, int] = {nid: 0 for nid in queue}
        ordered: list[str] = []

        while queue:
            curr = queue.popleft()
            ordered.append(curr)
            for dependent in sorted(rev_adj.get(curr, [])):
                dep_count[dependent] -= 1
                wave[dependent] = max(wave.get(dependent, 0), wave.get(curr, 0) + 1)
                if dep_count[dependent] == 0:
                    queue.append(dependent)

        cycle_detected = len(ordered) < len(nodes)
        if cycle_detected:
            max_wave = max(wave.values(), default=0) + 1
            for nid in sorted(nodes.keys()):
                if nid not in ordered:
                    wave[nid] = max_wave
                    ordered.append(nid)
        return wave, ordered, cycle_detected
