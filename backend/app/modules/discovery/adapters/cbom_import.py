"""Offline CycloneDX 1.6 CBOM import adapter with official schema validation and reassessment."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError
from pydantic_core import ErrorDetails

from app.core.errors import ValidationDomainError
from app.core.sanitization import (
    MAX_EVIDENCE_KEY_LENGTH,
    MAX_EVIDENCE_STRING_LENGTH,
    ensure_no_secret_patterns,
    parse_strict_json,
    validate_identifier,
    validate_optional_identifier,
)
from app.domain.types import PrimitiveRole
from app.modules.discovery.adapters.base import (
    DEFAULT_MAX_CBOM_BYTES,
    FORBIDDEN_CRYPTO_MATERIAL_TYPES,
    SHA256_HEX_RE,
    RawObservedAsset,
    check_mapping_payload_size,
    check_raw_payload_size,
    ensure_no_private_key_material,
)
from app.modules.discovery.cbom import validate_cyclonedx_cbom
from app.modules.discovery.contracts import (
    MAX_CBOM_COLLECTION_ITEMS,
    MAX_CBOM_DOCUMENT_DEPTH,
    MAX_CBOM_TOTAL_NODES,
    CryptoAssetType,
    sanitize_cbom_document_context,
)

_CYCLONEDX_ASSET_MAP: dict[str, CryptoAssetType] = {
    "algorithm": CryptoAssetType.ALGORITHM,
    "certificate": CryptoAssetType.CERTIFICATE,
    "protocol": CryptoAssetType.PROTOCOL,
    "related-crypto-material": CryptoAssetType.PUBLIC_KEY,
}

_WORKLOAD_COMPONENT_TYPES: frozenset[str] = frozenset(
    {
        "application",
        "framework",
        "container",
        "platform",
        "operating-system",
        "device",
        "device-driver",
        "firmware",
        "file",
        "machine-learning-model",
        "data",
    }
)

_PRIMITIVE_USAGE_MAP: dict[str, tuple[str, PrimitiveRole | None]] = {
    "kem": ("key_establishment", PrimitiveRole.KEM),
    "key-agree": ("key_agreement", PrimitiveRole.KEY_AGREEMENT),
    "signature": ("digital_signature", PrimitiveRole.DIGITAL_SIGNATURE),
    "ae": ("bulk_encryption", PrimitiveRole.SYMMETRIC_AEAD),
    "block-cipher": ("bulk_encryption", PrimitiveRole.SYMMETRIC_AEAD),
    "stream-cipher": ("stream_encryption", None),
    "kdf": ("key_derivation", PrimitiveRole.KDF),
    "hash": ("hashing", PrimitiveRole.HASH),
    "mac": ("message_authentication", None),
    "xof": ("extendable_output", None),
    "drbg": ("random_number_generation", None),
    "combiner": ("key_combiner", None),
    "pke": ("asymmetric_encryption", PrimitiveRole.ASYMMETRIC_ENCRYPTION),
}


class CbomImportAdapter:
    """Validates external CycloneDX 1.6 CBOM JSON and extracts factual observations."""

    def __init__(
        self,
        *,
        max_input_bytes: int = DEFAULT_MAX_CBOM_BYTES,
        max_items: int = MAX_CBOM_COLLECTION_ITEMS,
        max_total_nodes: int = MAX_CBOM_TOTAL_NODES,
    ) -> None:
        if max_input_bytes < 1 or max_input_bytes > DEFAULT_MAX_CBOM_BYTES:
            raise ValidationDomainError(
                f"max_input_bytes must be between 1 and {DEFAULT_MAX_CBOM_BYTES}."
            )
        if max_items < 1 or max_items > MAX_CBOM_COLLECTION_ITEMS:
            raise ValidationDomainError(
                f"max_items must be between 1 and {MAX_CBOM_COLLECTION_ITEMS}."
            )
        if max_total_nodes < 1 or max_total_nodes > MAX_CBOM_TOTAL_NODES:
            raise ValidationDomainError(
                f"max_total_nodes must be between 1 and {MAX_CBOM_TOTAL_NODES}."
            )
        self._max_input_bytes = max_input_bytes
        self._max_items = max_items
        self._max_total_nodes = max_total_nodes

    def discover(
        self,
        payload: Mapping[str, Any] | str,
        *,
        source_location: str,
        observed_at: datetime | None = None,
    ) -> list[RawObservedAsset]:
        """Validate a CycloneDX 1.6 CBOM document and emit RawObservedAsset entries."""
        clean_location = validate_identifier(
            source_location, field_name="source_location", max_length=512
        )
        timestamp = observed_at if observed_at is not None else datetime.now(UTC)

        if isinstance(payload, str):
            check_raw_payload_size(
                payload, max_bytes=self._max_input_bytes, source_label=clean_location
            )
            ensure_no_private_key_material(payload, source_label=clean_location)
            doc = parse_strict_json(
                payload,
                error_message=f"Malformed CycloneDX JSON in '{clean_location}'.",
            )
        elif isinstance(payload, Mapping):
            check_mapping_payload_size(
                payload,
                max_bytes=self._max_input_bytes,
                max_depth=MAX_CBOM_DOCUMENT_DEPTH,
                max_items=self._max_items,
                max_total_nodes=self._max_total_nodes,
                source_label=clean_location,
            )
            doc = dict(payload)
        else:
            raise ValidationDomainError("CBOM import payload must be a JSON string or object.")

        if not isinstance(doc, dict):
            raise ValidationDomainError("CBOM document must be a JSON object.")

        if doc.get("bomFormat") != "CycloneDX" or doc.get("specVersion") != "1.6":
            raise ValidationDomainError(
                "Only CycloneDX specVersion '1.6' CBOM documents are supported."
            )

        if "components" in doc and not isinstance(doc["components"], list):
            raise ValidationDomainError(
                "CycloneDX CBOM 'components' must be an array when provided."
            )

        validated_doc = validate_cyclonedx_cbom(
            doc,
            max_depth=MAX_CBOM_DOCUMENT_DEPTH,
            max_items=self._max_items,
            max_total_nodes=self._max_total_nodes,
        )

        raw_top_components = validated_doc.get("components")
        top_flat_components = _flatten_components(
            raw_top_components if isinstance(raw_top_components, list) else []
        )
        dep_edges, provides_edges = _build_dependency_maps(validated_doc.get("dependencies", []))
        metadata_obj = validated_doc.get("metadata")
        metadata_dict = metadata_obj if isinstance(metadata_obj, dict) else {}
        raw_meta_component = metadata_dict.get("component")
        metadata_component = _extract_metadata_component(
            raw_meta_component,
            dep_edges=dep_edges,
            provides_edges=provides_edges,
        )
        metadata_flat_components = _flatten_metadata_components(
            raw_meta_component,
            include_root=metadata_component is None,
        )
        flat_components = [*top_flat_components, *metadata_flat_components]
        _, metadata_ext_props = _extract_properties(metadata_dict.get("properties"))
        doc_services, doc_service_deps, service_ref_set = _extract_services_and_deps(
            validated_doc.get("services"),
            dep_edges=dep_edges,
            provides_edges=provides_edges,
        )
        (
            doc_workload_components,
            direct_workload_refs,
            direct_service_refs,
            all_workload_refs,
        ) = _collect_workload_contexts(
            flat_components=top_flat_components,
            metadata_flat_components=metadata_flat_components,
            metadata_component=metadata_component,
            service_refs=service_ref_set,
            dep_edges=dep_edges,
            provides_edges=provides_edges,
        )

        observations: list[RawObservedAsset] = []
        for idx, (comp, parent_ref) in enumerate(flat_components):
            obs = self._parse_component(
                comp,
                index=idx,
                parent_ref=parent_ref,
                dep_edges=dep_edges,
                provides_edges=provides_edges,
                direct_workload_refs=direct_workload_refs,
                direct_service_refs=direct_service_refs,
                all_workload_refs=all_workload_refs,
                source_location=clean_location,
                observed_at=timestamp,
            )
            if obs is not None:
                observations.append(obs)

        if observations and (
            metadata_component is not None
            or metadata_ext_props
            or doc_services
            or doc_service_deps
            or doc_workload_components
        ):
            first = observations[0]
            doc_context: dict[str, Any] = {}
            if metadata_component is not None:
                doc_context["metadata_component"] = metadata_component
            if metadata_ext_props:
                doc_context["metadata_properties"] = metadata_ext_props
            if doc_services:
                doc_context["services"] = doc_services
            if doc_service_deps:
                doc_context["service_dependencies"] = doc_service_deps
            if doc_workload_components:
                doc_context["workload_components"] = doc_workload_components
            sanitized_context = sanitize_cbom_document_context(
                doc_context, field_label="cbom_document_context"
            )
            observations[0] = first.model_copy(update={"cbom_document_context": sanitized_context})

        return observations

    def _parse_component(
        self,
        comp: dict[str, Any],
        *,
        index: int,
        parent_ref: str | None,
        dep_edges: dict[str, list[str]],
        provides_edges: dict[str, list[str]],
        direct_workload_refs: dict[str, list[str]],
        direct_service_refs: dict[str, list[str]],
        all_workload_refs: set[str],
        source_location: str,
        observed_at: datetime,
    ) -> RawObservedAsset | None:
        comp_type = comp.get("type")
        name = comp.get("name")
        if not isinstance(comp_type, str) or not isinstance(name, str) or not name.strip():
            raise ValidationDomainError(
                f"CBOM component[{index}] requires valid 'type' and 'name'."
            )

        bom_ref = comp.get("bom-ref")
        if bom_ref is not None and (not isinstance(bom_ref, str) or not bom_ref.strip()):
            raise ValidationDomainError(f"CBOM component[{index}] has invalid 'bom-ref'.")
        clean_ref = bom_ref.strip()[:128] if isinstance(bom_ref, str) else None

        props_map, ext_props = _extract_properties(comp.get("properties"))
        raw_is_inferred = props_map.get("qshield:is_inferred")
        if raw_is_inferred is not None:
            normalized_bool = raw_is_inferred.strip().lower()
            if normalized_bool not in {"true", "false"}:
                raise ValidationDomainError(
                    f"Invalid CBOM component[{index}] property 'qshield:is_inferred': "
                    "expected 'true' or 'false'."
                )
            is_inferred = normalized_bool == "true"
        else:
            is_inferred = False
        inference_basis = _opt_stripped(props_map.get("qshield:inference_basis"))

        location = validate_identifier(
            _extract_location(comp.get("evidence")) or source_location,
            field_name="source_location",
            max_length=512,
        )
        related_list = list(dep_edges.get(clean_ref, [])) if clean_ref else []
        provides_list = list(provides_edges.get(clean_ref, [])) if clean_ref else []
        effective_parent_ref = (
            parent_ref.strip()[:128]
            if isinstance(parent_ref, str) and parent_ref.strip()
            else _opt_stripped(props_map.get("qshield:parent_component_ref"))
        )

        linked_workload_refs = list(direct_workload_refs.get(clean_ref, [])) if clean_ref else []
        if (
            effective_parent_ref is not None
            and effective_parent_ref in all_workload_refs
            and effective_parent_ref not in linked_workload_refs
        ):
            linked_workload_refs.append(effective_parent_ref)
        linked_service_refs = direct_service_refs.get(clean_ref, []) if clean_ref else []

        if comp_type == "library":
            lib_evidence: dict[str, Any] = {
                "imported_component_type": "library",
                "imported_from_cbom": True,
            }
            orig_source = _resolve_original_source_type(props_map)
            if orig_source is not None:
                lib_evidence["original_source_type"] = orig_source
            if effective_parent_ref is not None:
                lib_evidence["parent_component_ref"] = effective_parent_ref[:128]
            for optional_meta_key in ("purl", "group", "cpe", "description"):
                opt_val = _opt_str(comp.get(optional_meta_key), 512)
                if opt_val is not None:
                    lib_evidence[f"component_{optional_meta_key}"] = opt_val
            if ext_props:
                lib_evidence["imported_properties"] = ext_props
            if linked_workload_refs:
                lib_evidence["workload_refs"] = list(linked_workload_refs)
            if linked_service_refs:
                lib_evidence["service_refs"] = list(linked_service_refs)
            if provides_list:
                lib_evidence["related_provides_refs"] = list(dict.fromkeys(provides_list))
            return _build_observed_asset(
                index=index,
                bom_ref=clean_ref,
                related_refs=tuple(sorted(set(related_list))),
                asset_type=CryptoAssetType.LIBRARY,
                source_type="cbom_import",
                source_location=location,
                observed_at=observed_at,
                is_inferred=True,
                inference_basis=inference_basis or "cbom_import_library",
                raw_algorithm_name=_opt_stripped(props_map.get("qshield:raw_algorithm_name"))
                or name.strip()[:128],
                usage_context="dependency_inventory",
                provider_name=_opt_stripped(props_map.get("qshield:provider_name")),
                provider_version=_opt_stripped(props_map.get("qshield:provider_version")),
                package_name=name.strip()[:256],
                package_version=_opt_str(comp.get("version"), 64),
                package_ecosystem=_opt_stripped(props_map.get("qshield:package_ecosystem")),
                evidence_metadata=lib_evidence,
            )

        if comp_type in _WORKLOAD_COMPONENT_TYPES:
            # Non-cryptographic root/workload components provide dependency context without
            # fabricating cryptographic asset rows.
            return None

        if comp_type != "cryptographic-asset":
            raise ValidationDomainError(
                f"Unsupported CBOM component type '{comp_type}' at index {index}."
            )

        crypto_props = comp.get("cryptoProperties")
        if not isinstance(crypto_props, dict):
            raise ValidationDomainError(
                f"CBOM cryptographic-asset component[{index}] missing 'cryptoProperties'."
            )

        raw_asset_type = crypto_props.get("assetType")
        if not isinstance(raw_asset_type, str) or raw_asset_type not in _CYCLONEDX_ASSET_MAP:
            raise ValidationDomainError(
                f"Unsupported cryptoProperties.assetType '{raw_asset_type}' at index {index}."
            )

        mat_props = crypto_props.get("relatedCryptoMaterialProperties")
        if isinstance(mat_props, dict):
            mat_type = str(mat_props.get("type", "")).lower()
            if mat_type in FORBIDDEN_CRYPTO_MATERIAL_TYPES or "value" in mat_props:
                raise ValidationDomainError(
                    "Private/secret cryptographic key material is forbidden in CBOM imports."
                )

        if (
            raw_asset_type == "algorithm"
            and props_map.get("qshield:component_role") == "companion_algorithm"
        ):
            # Companion algorithm components are derived CBOM representation nodes, not
            # independent persisted discovery assets.
            return None

        asset_type = _CYCLONEDX_ASSET_MAP[raw_asset_type]
        oid = _opt_str(crypto_props.get("oid"), 128)
        alg_props = crypto_props.get("algorithmProperties")
        cert_props = crypto_props.get("certificateProperties")
        proto_props = crypto_props.get("protocolProperties")

        if is_inferred and not inference_basis:
            inference_basis = "cbom_import"

        raw_alg_name = (
            _opt_stripped(props_map.get("qshield:raw_algorithm_name")) or name.strip()[:128]
        )
        usage_context = _opt_stripped(props_map.get("qshield:usage_context")) or "unknown_context"
        primitive_role: PrimitiveRole | None = None
        key_size_bits = _parse_qshield_int(
            props_map.get("qshield:key_size_bits"),
            prop_name="qshield:key_size_bits",
            index=index,
        )
        curve_name = _opt_stripped(props_map.get("qshield:curve_name"))
        signature_scheme = _opt_stripped(props_map.get("qshield:signature_scheme"))
        signature_oid = _opt_stripped(props_map.get("qshield:signature_oid"))
        provider_name = _opt_stripped(props_map.get("qshield:provider_name"))
        provider_version = _opt_stripped(props_map.get("qshield:provider_version"))
        package_ecosystem = _opt_stripped(props_map.get("qshield:package_ecosystem"))
        cert_serial_number = _opt_stripped(props_map.get("qshield:cert_serial_number"))
        cert_sha256_fingerprint = _opt_stripped(props_map.get("qshield:cert_sha256_fingerprint"))

        evidence_meta: dict[str, Any] = {
            "imported_asset_type": raw_asset_type,
            "imported_readiness_ignored": True,
            "imported_from_cbom": True,
        }
        orig_source = _resolve_original_source_type(props_map)
        if orig_source is not None:
            evidence_meta["original_source_type"] = orig_source
        if effective_parent_ref is not None:
            evidence_meta["parent_component_ref"] = effective_parent_ref[:128]
        for prop_key, meta_key in (
            ("qshield:spki_oid", "spki_oid"),
            ("qshield:signature_scheme_name", "signature_scheme_name"),
            ("qshield:signature_digest", "signature_digest"),
            ("qshield:directive", "directive"),
        ):
            meta_val = _opt_stripped(props_map.get(prop_key))
            if meta_val is not None:
                evidence_meta[meta_key] = meta_val
        if ext_props:
            evidence_meta["imported_properties"] = ext_props
        if linked_workload_refs:
            evidence_meta["workload_refs"] = list(linked_workload_refs)
        if linked_service_refs:
            evidence_meta["service_refs"] = list(linked_service_refs)
        if provides_list:
            evidence_meta["related_provides_refs"] = list(dict.fromkeys(provides_list))

        if isinstance(alg_props, dict):
            param_id = _opt_str(alg_props.get("parameterSetIdentifier"), 128)
            if param_id is not None and not props_map.get("qshield:raw_algorithm_name"):
                raw_alg_name = param_id
            curve_name = _opt_str(alg_props.get("curve"), 64) or curve_name
            primitive = _opt_str(alg_props.get("primitive"), 64)
            if primitive and primitive in _PRIMITIVE_USAGE_MAP:
                default_usage, mapped_role = _PRIMITIVE_USAGE_MAP[primitive]
                if mapped_role is not None:
                    primitive_role = mapped_role
                if usage_context == "unknown_context":
                    usage_context = default_usage
            classical_level = alg_props.get("classicalSecurityLevel")
            if (
                isinstance(classical_level, int)
                and not isinstance(classical_level, bool)
                and classical_level >= 0
            ):
                evidence_meta["classical_security_level"] = classical_level
            preserved_alg_props = _extract_preserved_algorithm_properties(alg_props)
            if preserved_alg_props:
                evidence_meta["algorithm_properties"] = preserved_alg_props

        if isinstance(mat_props, dict):
            raw_size = mat_props.get("size")
            if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size > 0:
                key_size_bits = raw_size
            mat_id = _opt_fingerprint(mat_props.get("id"))
            if cert_sha256_fingerprint is None and mat_id is not None:
                cert_sha256_fingerprint = mat_id
            alg_ref = _opt_str(mat_props.get("algorithmRef"), 128)
            if alg_ref is not None:
                evidence_meta["algorithm_ref"] = alg_ref
            if usage_context == "unknown_context":
                usage_context = "tls_certificate"

        cert_subject = _opt_stripped(props_map.get("qshield:cert_subject"))
        cert_issuer = _opt_stripped(props_map.get("qshield:cert_issuer"))
        cert_not_before = _parse_qshield_datetime(
            props_map.get("qshield:cert_not_before"),
            prop_name="qshield:cert_not_before",
            index=index,
        )
        cert_not_after = _parse_qshield_datetime(
            props_map.get("qshield:cert_not_after"),
            prop_name="qshield:cert_not_after",
            index=index,
        )

        if isinstance(cert_props, dict):
            cert_subject = _opt_str(cert_props.get("subjectName"), 512) or cert_subject
            cert_issuer = _opt_str(cert_props.get("issuerName"), 512) or cert_issuer
            cert_not_before = (
                _parse_opt_datetime(cert_props.get("notValidBefore")) or cert_not_before
            )
            cert_not_after = _parse_opt_datetime(cert_props.get("notValidAfter")) or cert_not_after
            cert_format = _opt_str(cert_props.get("certificateFormat"), 64)
            if cert_format is not None:
                evidence_meta["certificate_format"] = cert_format
            sig_alg_ref = _opt_str(cert_props.get("signatureAlgorithmRef"), 128)
            if sig_alg_ref is not None:
                evidence_meta["signature_algorithm_ref"] = sig_alg_ref
            pk_ref = _opt_str(cert_props.get("subjectPublicKeyRef"), 128)
            if pk_ref is not None:
                evidence_meta["subject_public_key_ref"] = pk_ref
            if usage_context == "unknown_context":
                usage_context = "certificate_signature"
            if primitive_role is None:
                primitive_role = PrimitiveRole.DIGITAL_SIGNATURE

        tls_version = _opt_stripped(props_map.get("qshield:tls_version"))
        cipher_suite = _opt_stripped(props_map.get("qshield:cipher_suite"))

        if isinstance(proto_props, dict):
            tls_version = _opt_str(proto_props.get("version"), 32) or tls_version
            proto_type = _opt_str(proto_props.get("type"), 32)
            if proto_type is not None:
                evidence_meta["protocol_type"] = proto_type
            raw_suites = proto_props.get("cipherSuites")
            if isinstance(raw_suites, list) and raw_suites:
                normalized_suites: list[dict[str, Any]] = []
                cipher_alg_refs: list[str] = []
                for suite_item in raw_suites:
                    if not isinstance(suite_item, dict):
                        continue
                    suite_entry: dict[str, Any] = {}
                    suite_name = _opt_str(suite_item.get("name"), 128)
                    if suite_name is not None:
                        suite_entry["name"] = suite_name
                        if cipher_suite is None:
                            cipher_suite = suite_name
                    algs = suite_item.get("algorithms")
                    if isinstance(algs, list):
                        suite_algs: list[str] = []
                        for alg_ref in algs:
                            if isinstance(alg_ref, str) and alg_ref.strip():
                                cleaned_alg_ref = alg_ref.strip()[:128]
                                if cleaned_alg_ref not in suite_algs:
                                    suite_algs.append(cleaned_alg_ref)
                                if cleaned_alg_ref not in cipher_alg_refs:
                                    cipher_alg_refs.append(cleaned_alg_ref)
                        if suite_algs:
                            suite_entry["algorithms"] = suite_algs
                    raw_ids = suite_item.get("identifiers")
                    if isinstance(raw_ids, list):
                        suite_ids: list[str] = []
                        for ident in raw_ids:
                            if isinstance(ident, str) and ident.strip():
                                cleaned_id = ident.strip()[:128]
                                if cleaned_id not in suite_ids:
                                    suite_ids.append(cleaned_id)
                        if suite_ids:
                            suite_entry["identifiers"] = suite_ids
                    if suite_entry:
                        normalized_suites.append(suite_entry)
                if normalized_suites:
                    evidence_meta["cipher_suites"] = normalized_suites
                if cipher_alg_refs:
                    evidence_meta["cipher_algorithm_refs"] = cipher_alg_refs
            raw_proto_refs = proto_props.get("cryptoRefArray")
            if isinstance(raw_proto_refs, list):
                proto_ref_array: list[str] = []
                for proto_ref in raw_proto_refs:
                    if isinstance(proto_ref, str) and proto_ref.strip():
                        cleaned_proto_ref = proto_ref.strip()[:128]
                        if cleaned_proto_ref not in proto_ref_array:
                            proto_ref_array.append(cleaned_proto_ref)
                if proto_ref_array:
                    evidence_meta["protocol_crypto_ref_array"] = proto_ref_array
            if usage_context == "unknown_context":
                usage_context = (
                    "tls_cipher_suite" if cipher_suite is not None else "tls_protocol_policy"
                )

        return _build_observed_asset(
            index=index,
            bom_ref=clean_ref,
            related_refs=tuple(sorted(set(related_list))),
            asset_type=asset_type,
            source_type="cbom_import",
            source_location=location,
            observed_at=observed_at,
            is_inferred=is_inferred,
            inference_basis=inference_basis,
            raw_algorithm_name=raw_alg_name,
            usage_context=usage_context,
            primitive_role=primitive_role,
            oid_or_iana_id=oid,
            key_size_bits=key_size_bits,
            curve_name=curve_name,
            signature_scheme=signature_scheme,
            signature_oid=signature_oid,
            tls_version=tls_version,
            cipher_suite=cipher_suite,
            provider_name=provider_name,
            provider_version=provider_version,
            cert_subject=cert_subject,
            cert_issuer=cert_issuer,
            cert_serial_number=cert_serial_number,
            cert_not_before=cert_not_before,
            cert_not_after=cert_not_after,
            cert_sha256_fingerprint=cert_sha256_fingerprint,
            package_ecosystem=package_ecosystem,
            evidence_metadata=evidence_meta,
        )


def _flatten_components(
    components: list[dict[str, Any]],
    *,
    parent_ref: str | None = None,
) -> list[tuple[dict[str, Any], str | None]]:
    flattened: list[tuple[dict[str, Any], str | None]] = []
    for comp in components:
        flattened.append((comp, parent_ref))
        nested = comp.get("components")
        if isinstance(nested, list) and nested:
            comp_ref = comp.get("bom-ref")
            child_parent = (
                comp_ref.strip() if isinstance(comp_ref, str) and comp_ref.strip() else parent_ref
            )
            flattened.extend(_flatten_components(nested, parent_ref=child_parent))
    return flattened


def _flatten_metadata_components(
    raw_meta_comp: Any,
    *,
    include_root: bool,
) -> list[tuple[dict[str, Any], str | None]]:
    """Flatten components nested under metadata.component for crypto/library extraction."""
    if not isinstance(raw_meta_comp, dict):
        return []
    if include_root:
        return _flatten_components([raw_meta_comp], parent_ref=None)
    nested = raw_meta_comp.get("components")
    if not isinstance(nested, list) or not nested:
        return []
    raw_ref = raw_meta_comp.get("bom-ref")
    parent_ref = raw_ref.strip() if isinstance(raw_ref, str) and raw_ref.strip() else None
    return _flatten_components(nested, parent_ref=parent_ref)


def _build_dependency_maps(
    raw_dependencies: Any,
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    dep_map: dict[str, list[str]] = {}
    provides_map: dict[str, list[str]] = {}
    if not isinstance(raw_dependencies, list):
        return dep_map, provides_map
    for dep in raw_dependencies:
        if not isinstance(dep, dict):
            continue
        ref = dep.get("ref")
        if not isinstance(ref, str) or not ref.strip():
            continue
        clean_src = ref.strip()
        depends_on = dep.get("dependsOn")
        if isinstance(depends_on, list):
            targets = dep_map.setdefault(clean_src, [])
            seen_targets = set(targets)
            for target in depends_on:
                if isinstance(target, str):
                    clean_target = target.strip()
                    if clean_target and clean_target not in seen_targets:
                        seen_targets.add(clean_target)
                        targets.append(clean_target)
        provides = dep.get("provides")
        if isinstance(provides, list):
            prov_targets = provides_map.setdefault(clean_src, [])
            seen_provs = set(prov_targets)
            for prov in provides:
                if isinstance(prov, str):
                    clean_prov = prov.strip()
                    if clean_prov and clean_prov not in seen_provs:
                        seen_provs.add(clean_prov)
                        prov_targets.append(clean_prov)
    return dep_map, provides_map


def _extract_metadata_component(
    raw_comp: Any,
    *,
    dep_edges: dict[str, list[str]],
    provides_edges: dict[str, list[str]],
) -> dict[str, Any] | None:
    if not isinstance(raw_comp, dict):
        return None
    comp_type = raw_comp.get("type")
    name = raw_comp.get("name")
    if (
        not isinstance(comp_type, str)
        or comp_type not in _WORKLOAD_COMPONENT_TYPES
        or not isinstance(name, str)
        or not name.strip()
    ):
        return None

    raw_ref = raw_comp.get("bom-ref")
    clean_ref = (
        validate_identifier(raw_ref, field_name="metadata.component.bom-ref", max_length=128)
        if isinstance(raw_ref, str) and raw_ref.strip()
        else None
    )
    entry: dict[str, Any] = {
        "type": comp_type,
        "name": validate_identifier(name, field_name="metadata.component.name", max_length=256),
        "is_metadata_root": True,
    }
    if clean_ref is not None:
        entry["bom_ref"] = clean_ref
        if dep_edges.get(clean_ref):
            entry["depends_on"] = list(dep_edges[clean_ref])
        if provides_edges.get(clean_ref):
            entry["provides"] = list(provides_edges[clean_ref])
    for field_name, max_len in (
        ("version", 64),
        ("group", 256),
        ("purl", 512),
        ("cpe", 512),
        ("description", 512),
    ):
        field_val = _opt_str(raw_comp.get(field_name), max_len)
        if field_val is not None:
            entry[field_name] = field_val
    _, ext_props = _extract_properties(raw_comp.get("properties"))
    if ext_props:
        entry["properties"] = ext_props
    raw_children = raw_comp.get("components")
    if isinstance(raw_children, list) and raw_children:
        children: list[dict[str, Any]] = []
        for child in raw_children:
            extracted_child = _extract_metadata_component(
                child,
                dep_edges=dep_edges,
                provides_edges=provides_edges,
            )
            if extracted_child is not None:
                children.append(extracted_child)
        if children:
            entry["components"] = children
    return entry


def _extract_services_and_deps(
    raw_services: Any,
    *,
    dep_edges: dict[str, list[str]],
    provides_edges: dict[str, list[str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], set[str]]:
    if not isinstance(raw_services, list) or not raw_services:
        return [], [], set()
    collected_service_refs: list[str] = []
    seen_service_refs: set[str] = set()

    def _clean_service(raw_svc: dict[str, Any]) -> dict[str, Any]:
        cleaned: dict[str, Any] = {}
        raw_ref = raw_svc.get("bom-ref")
        if isinstance(raw_ref, str) and raw_ref.strip():
            clean_ref = validate_identifier(
                raw_ref, field_name="services[].bom-ref", max_length=128
            )
            cleaned["bom-ref"] = clean_ref
            if clean_ref not in seen_service_refs:
                seen_service_refs.add(clean_ref)
                collected_service_refs.append(clean_ref)
        for key, value in raw_svc.items():
            if key == "bom-ref":
                continue
            if key == "properties":
                _, ext_props = _extract_properties(value)
                if ext_props:
                    cleaned["properties"] = ext_props
            elif key == "services" and isinstance(value, list):
                nested = [_clean_service(item) for item in value if isinstance(item, dict)]
                if nested:
                    cleaned["services"] = nested
            else:
                cleaned[key] = value
        return cleaned

    cleaned_services = [_clean_service(svc) for svc in raw_services if isinstance(svc, dict)]
    service_deps: list[dict[str, Any]] = []
    for svc_ref in collected_service_refs:
        deps = dep_edges.get(svc_ref, [])
        provs = provides_edges.get(svc_ref, [])
        if deps or provs:
            dep_item: dict[str, Any] = {"ref": svc_ref}
            if deps:
                dep_item["depends_on"] = list(deps)
            if provs:
                dep_item["provides"] = list(provs)
            service_deps.append(dep_item)
    return cleaned_services, service_deps, seen_service_refs


def _collect_workload_contexts(
    *,
    flat_components: list[tuple[dict[str, Any], str | None]],
    metadata_flat_components: list[tuple[dict[str, Any], str | None]],
    metadata_component: dict[str, Any] | None,
    service_refs: set[str],
    dep_edges: dict[str, list[str]],
    provides_edges: dict[str, list[str]],
) -> tuple[list[dict[str, Any]], dict[str, list[str]], dict[str, list[str]], set[str]]:
    """Collect document-level workload descriptors once and map per-asset direct references."""
    workload_by_ref: dict[str, dict[str, Any]] = {}
    root_workload_refs: set[str] = set()

    def _register_metadata_refs(node: dict[str, Any]) -> None:
        node_ref = node.get("bom_ref")
        if isinstance(node_ref, str) and node_ref:
            root_workload_refs.add(node_ref)
        for child in node.get("components", []):
            if isinstance(child, dict):
                _register_metadata_refs(child)

    if metadata_component is not None:
        _register_metadata_refs(metadata_component)

    # Scan both top-level and metadata-nested components so workloads nested under
    # non-workload metadata children (e.g., application -> library -> container) are
    # preserved without duplicating workloads already captured in metadata_component.
    for comp, parent_ref in [*flat_components, *metadata_flat_components]:
        comp_type = comp.get("type")
        comp_ref = comp.get("bom-ref")
        name = comp.get("name")
        if (
            isinstance(comp_type, str)
            and comp_type in _WORKLOAD_COMPONENT_TYPES
            and isinstance(comp_ref, str)
            and comp_ref.strip()
            and isinstance(name, str)
            and name.strip()
        ):
            clean_ref = comp_ref.strip()[:128]
            if clean_ref in root_workload_refs:
                continue
            entry: dict[str, Any] = {
                "bom_ref": clean_ref,
                "type": comp_type,
                "name": name.strip()[:256],
            }
            for field_name, max_len in (
                ("version", 64),
                ("group", 256),
                ("purl", 512),
                ("cpe", 512),
                ("description", 512),
            ):
                field_val = _opt_str(comp.get(field_name), max_len)
                if field_val is not None:
                    entry[field_name] = field_val
            _, wl_ext_props = _extract_properties(comp.get("properties"))
            if wl_ext_props:
                entry["properties"] = wl_ext_props
            if parent_ref is not None:
                entry["parent_ref"] = parent_ref[:128]
            deps = dep_edges.get(clean_ref)
            if deps:
                entry["depends_on"] = list(deps)
            provs = provides_edges.get(clean_ref)
            if provs:
                entry["provides"] = list(provs)
            workload_by_ref[clean_ref] = entry

    all_workload_refs = root_workload_refs | set(workload_by_ref.keys())
    non_asset_refs = all_workload_refs | service_refs

    direct_workload_refs: dict[str, list[str]] = {}
    seen_workload_links: dict[str, set[str]] = {}
    direct_service_refs: dict[str, list[str]] = {}
    seen_service_links: dict[str, set[str]] = {}

    for edge_map in (dep_edges, provides_edges):
        for src_ref, targets in edge_map.items():
            if src_ref in all_workload_refs:
                for target_ref in targets:
                    if target_ref not in non_asset_refs:
                        seen = seen_workload_links.setdefault(target_ref, set())
                        if src_ref not in seen:
                            seen.add(src_ref)
                            direct_workload_refs.setdefault(target_ref, []).append(src_ref)
            elif src_ref in service_refs:
                for target_ref in targets:
                    if target_ref not in non_asset_refs:
                        seen = seen_service_links.setdefault(target_ref, set())
                        if src_ref not in seen:
                            seen.add(src_ref)
                            direct_service_refs.setdefault(target_ref, []).append(src_ref)

    for comp, parent_ref in [*flat_components, *metadata_flat_components]:
        comp_ref = comp.get("bom-ref")
        if (
            isinstance(comp_ref, str)
            and comp_ref.strip()
            and comp_type_is_non_workload(comp.get("type"))
            and parent_ref is not None
            and parent_ref in all_workload_refs
        ):
            clean_target_ref = comp_ref.strip()
            seen = seen_workload_links.setdefault(clean_target_ref, set())
            if parent_ref not in seen:
                seen.add(parent_ref)
                direct_workload_refs.setdefault(clean_target_ref, []).append(parent_ref)

    return (
        list(workload_by_ref.values()),
        direct_workload_refs,
        direct_service_refs,
        all_workload_refs,
    )


def comp_type_is_non_workload(comp_type: Any) -> bool:
    return isinstance(comp_type, str) and comp_type not in _WORKLOAD_COMPONENT_TYPES


def _resolve_original_source_type(props_map: dict[str, str]) -> str | None:
    explicit_orig = props_map.get("qshield:original_source_type")
    if explicit_orig is not None:
        return validate_optional_identifier(
            explicit_orig, field_name="original_source_type", max_length=64
        )
    source_type_prop = props_map.get("qshield:source_type")
    if source_type_prop is not None and source_type_prop.strip() != "cbom_import":
        return validate_optional_identifier(
            source_type_prop, field_name="original_source_type", max_length=64
        )
    return None


def _extract_preserved_algorithm_properties(alg_props: dict[str, Any]) -> dict[str, Any]:
    preserved: dict[str, Any] = {}
    for str_key, max_len in (
        ("primitive", 64),
        ("executionEnvironment", 64),
        ("implementationPlatform", 64),
        ("mode", 64),
        ("padding", 64),
    ):
        val = _opt_str(alg_props.get(str_key), max_len)
        if val is not None:
            preserved[str_key] = val
    for list_key in ("certificationLevel", "cryptoFunctions"):
        raw_list = alg_props.get(list_key)
        if isinstance(raw_list, list):
            cleaned_items: list[str] = []
            for item in raw_list:
                if isinstance(item, str) and item.strip():
                    cleaned = item.strip()[:64]
                    if cleaned not in cleaned_items:
                        cleaned_items.append(cleaned)
            if cleaned_items:
                preserved[list_key] = cleaned_items
    return preserved


def _extract_properties(raw_props: Any) -> tuple[dict[str, str], list[dict[str, str]]]:
    qshield: dict[str, str] = {}
    external: list[dict[str, str]] = []
    if isinstance(raw_props, list):
        for prop in raw_props:
            if not isinstance(prop, dict):
                continue
            raw_name = prop.get("name")
            if not isinstance(raw_name, str):
                continue
            clean_name = validate_identifier(
                raw_name, field_name="property.name", max_length=MAX_EVIDENCE_KEY_LENGTH
            )
            has_value = "value" in prop and prop["value"] is not None
            raw_val = prop.get("value") if has_value else None
            if raw_val is not None:
                if not isinstance(raw_val, str):
                    raise ValidationDomainError(
                        f"CBOM property '{clean_name}' value must be a string."
                    )
                if len(raw_val) > MAX_EVIDENCE_STRING_LENGTH:
                    raise ValidationDomainError(
                        f"CBOM property '{clean_name}' value exceeds maximum length "
                        f"({MAX_EVIDENCE_STRING_LENGTH})."
                    )
                ensure_no_secret_patterns(raw_val, field_label="property.value")
            if clean_name.startswith("qshield:"):
                if raw_val is not None and raw_val.strip():
                    qshield[clean_name] = raw_val
            else:
                entry: dict[str, str] = {"name": clean_name}
                if has_value and raw_val is not None:
                    entry["value"] = raw_val
                external.append(entry)
    return qshield, external


def _extract_location(evidence: Any) -> str | None:
    if isinstance(evidence, dict):
        occurrences = evidence.get("occurrences")
        if isinstance(occurrences, list) and occurrences:
            first = occurrences[0]
            if isinstance(first, dict):
                raw_loc = first.get("location")
                if isinstance(raw_loc, str):
                    loc = raw_loc.strip()
                    if loc:
                        return loc
    return None


def _build_observed_asset(*, index: int, **kwargs: Any) -> RawObservedAsset:
    try:
        return RawObservedAsset(**kwargs)
    except ValidationError as exc:
        details = "; ".join(_format_pydantic_error(err) for err in exc.errors()[:5])
        raise ValidationDomainError(
            f"Invalid CBOM component[{index}] observation: {details}"
        ) from exc


def _format_pydantic_error(err: ErrorDetails) -> str:
    loc_parts = [str(part) for part in err.get("loc", ())]
    loc = ".".join(loc_parts) if loc_parts else "component"
    raw_msg = str(err.get("msg", "validation error"))
    if raw_msg.startswith("Value error, "):
        raw_msg = raw_msg.removeprefix("Value error, ")
    return f"at '{loc}': {raw_msg}"


def _opt_stripped(value: Any) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned:
            return cleaned
    return None


def _opt_str(value: Any, max_len: int) -> str | None:
    if isinstance(value, str):
        cleaned: str = value.strip()
        if cleaned:
            return cleaned[:max_len]
    return None


def _parse_qshield_int(value: str | None, *, prop_name: str, index: int) -> int | None:
    if value is None:
        return None
    try:
        return int(value.strip())
    except ValueError as exc:
        raise ValidationDomainError(
            f"Invalid CBOM component[{index}] property '{prop_name}': expected a positive integer."
        ) from exc


def _opt_fingerprint(value: Any) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        if SHA256_HEX_RE.fullmatch(cleaned):
            return cleaned.lower()
    return None


def _parse_qshield_datetime(value: str | None, *, prop_name: str, index: int) -> datetime | None:
    if value is None:
        return None
    parsed = _parse_opt_datetime(value)
    if parsed is None:
        raise ValidationDomainError(
            f"Invalid CBOM component[{index}] property '{prop_name}': "
            "expected an ISO-8601 timestamp."
        )
    return parsed


def _parse_opt_datetime(value: str | None) -> datetime | None:
    if value is None or not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed
