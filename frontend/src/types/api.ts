export interface ErrorDetail {
  code: string;
  message: string;
  request_id: string;
  details?: Array<Record<string, unknown>> | null;
}

export interface ErrorResponse {
  error: ErrorDetail;
}

export interface HealthResponse {
  status: "ok";
  version: string;
}

export interface ReadinessResponse {
  status: "ready" | "degraded";
  database: "ok" | "unavailable";
  version: string;
}

export type DataAvailabilityStatus = "ok" | "empty" | "partial" | "unavailable";
export type RiskSeverity = "critical" | "high" | "medium" | "low" | "info";
export type CryptographicMode = "classical" | "hybrid" | "post_quantum" | "unknown";
export type QuantumReadinessStatus =
  | "quantum_safe"
  | "hybrid"
  | "quantum_vulnerable"
  | "unknown";

export type ReportType =
  | "executive_posture"
  | "hndl_risk_brief"
  | "pqc_migration_status";
export type ReportFormat = "html" | "pdf";
export type ReportStatus = "completed" | "failed" | "expired";

export interface MetricDefinition {
  metric_key: string;
  definition: string;
  authoritative_source: string;
}

export interface HighPriorityAssetView {
  asset_id: string;
  snapshot_id: string;
  source_type: string;
  source_location: string;
  asset_type: string;
  normalized_algorithm: string;
  primitive_role: string;
  cryptographic_mode: CryptographicMode;
  readiness: QuantumReadinessStatus;
  severity: RiskSeverity;
  provider_name: string | null;
  observed_at: string;
}

export interface CriticalRiskFindingView {
  finding_id: string | null;
  assessment_id: string;
  snapshot_id: string;
  asset_id: string;
  normalized_algorithm: string;
  source_location: string;
  overall_severity: RiskSeverity;
  confidence_level: string;
  exposure_category: string;
  migration_urgency_score: number;
  hndl_data_exposure_score: number;
  data_sensitivity: string | null;
  asset_criticality: string | null;
  has_missing_evidence: boolean;
  has_conflicting_evidence: boolean;
}

export interface MigrationPlanStatusItem {
  plan_id: string;
  plan_name: string;
  snapshot_id: string;
  current_version: number;
  status: string;
  current_stage: string;
  reassessment_required: boolean;
  total_assets_in_scope: number;
  blocker_count: number;
  updated_at: string;
}

export interface OpenBlockerSummaryView {
  blocker_id: string | null;
  plan_id: string;
  plan_name: string;
  blocker_key: string;
  category: string;
  severity: RiskSeverity;
  title: string;
  resolution_criteria: string;
}

export interface VaultPostureSummary {
  total_keys: number;
  active_keys: number;
  deprecated_keys: number;
  retired_keys: number;
  deprecated_keys_with_dependents: number;
  active_files: number;
  total_ciphertext_bytes: number;
  files_by_mode: Record<string, number>;
  pqc_or_hybrid_files_count: number;
  classical_files_count: number;
}

export interface CommunicationsPostureSummary {
  total_conversations: number;
  active_conversations: number;
  archived_conversations: number;
  active_sessions: number;
  revoked_sessions: number;
  total_messages: number;
  sessions_by_mode: Record<string, number>;
  ml_kem_768_supported: boolean;
  hybrid_x25519_mlkem768_supported: boolean;
  security_model: string;
}

export interface GovernancePostureSummary {
  tenant_registered: boolean;
  tenant_status: string;
  active_users: number;
  invited_users: number;
  suspended_users: number;
  total_roles: number;
  active_enterprise_policy_name: string | null;
  active_enterprise_policy_version: number | null;
  minimum_protection_mode: CryptographicMode | null;
  pending_approvals_count: number;
  approved_requests_count: number;
  activity_events_count: number;
}

export interface DashboardSummaryResponse {
  tenant_id: string;
  generated_at: string;
  data_status: DataAvailabilityStatus;
  module_availability: Record<string, DataAvailabilityStatus>;
  data_warnings: string[];
  total_discovered_assets: number;
  unique_targets_count: number;
  active_snapshots_count: number;
  classical_count: number;
  pqc_count: number;
  hybrid_count: number;
  unknown_count: number;
  quantum_vulnerable_count: number;
  hndl_severity_distribution: Record<string, number>;
  critical_high_findings_count: number;
  migration_plans_by_status: Record<string, number>;
  migration_completion_percent: number | null;
  open_blockers_count: number;
  unresolved_dependencies_count: number;
  provider_readiness_verified_count: number;
  provider_readiness_unverified_count: number;
  provider_capability_gaps_count: number;
  assessment_coverage_percent: number | null;
  evidence_completeness_percent: number | null;
  stale_assessments_count: number;
  stale_plans_count: number;
  incomplete_evidence_assets_count: number;
  vault_summary?: VaultPostureSummary | null;
  communications_summary?: CommunicationsPostureSummary | null;
  governance_summary?: GovernancePostureSummary | null;
  metric_definitions: MetricDefinition[];
}

export interface TopAlgorithmRow {
  normalized_algorithm: string;
  cryptographic_mode: string;
  readiness: string;
  count: number;
}

export interface AssetAnalyticsResponse {
  tenant_id: string;
  generated_at: string;
  data_status: DataAvailabilityStatus;
  data_warnings: string[];
  total_unique_assets: number;
  by_cryptographic_mode: Record<string, number>;
  by_readiness: Record<string, number>;
  by_asset_type: Record<string, number>;
  by_source_type: Record<string, number>;
  top_algorithms: TopAlgorithmRow[];
  high_priority_assets: HighPriorityAssetView[];
  total_high_priority_assets: number;
  limit: number;
  offset: number;
}

export interface RiskAnalyticsResponse {
  tenant_id: string;
  generated_at: string;
  data_status: DataAvailabilityStatus;
  data_warnings: string[];
  total_assessments_evaluated: number;
  total_findings: number;
  stale_assessments_count: number;
  incomplete_evidence_findings_count: number;
  by_severity: Record<string, number>;
  by_exposure_category: Record<string, number>;
  by_confidence_level: Record<string, number>;
  by_asset_criticality: Record<string, number>;
  by_algorithm_category: Record<string, number>;
  critical_findings: CriticalRiskFindingView[];
  total_critical_findings: number;
  limit: number;
  offset: number;
}

export interface MigrationAnalyticsResponse {
  tenant_id: string;
  generated_at: string;
  data_status: DataAvailabilityStatus;
  data_warnings: string[];
  total_plans: number;
  stale_plans_count: number;
  migration_completion_percent: number | null;
  plans_by_status: Record<string, number>;
  plans_by_stage: Record<string, number>;
  decisions_by_type: Record<string, number>;
  open_blockers_total: number;
  open_blockers_by_severity: Record<string, number>;
  open_blockers_by_category: Record<string, number>;
  unresolved_dependencies_total: number;
  cycles_detected_plans: number;
  ambiguous_dependency_plans: number;
  provider_verified_decisions: number;
  provider_unverified_decisions: number;
  provider_failed_decisions: number;
  plans: MigrationPlanStatusItem[];
  open_blockers: OpenBlockerSummaryView[];
  limit: number;
  offset: number;
}

export interface HistoricalTrendPoint {
  recorded_at: string;
  point_type: "hndl_assessment" | "migration_plan_version";
  reference_id: string;
  label: string;
  total_assets: number;
  critical_high_count: number;
  quantum_vulnerable_count: number;
  migration_completion_percent: number | null;
  average_urgency_score: number | null;
}

export interface DashboardTrendsResponse {
  tenant_id: string;
  generated_at: string;
  data_status: DataAvailabilityStatus;
  data_warnings: string[];
  start_date: string;
  end_date: string;
  points: HistoricalTrendPoint[];
  total_points: number;
  limit: number;
  offset: number;
}

export interface CreateExecutiveReportRequest {
  title: string;
  report_type: ReportType;
  report_format: ReportFormat;
  retention_days?: number;
  reporting_period_start?: string | null;
  reporting_period_end?: string | null;
  request_id?: string | null;
}

export interface ExecutiveReportSummary {
  report_id: string;
  tenant_id: string;
  title: string;
  report_type: ReportType;
  report_format: ReportFormat;
  status: ReportStatus;
  reporting_period_start: string | null;
  reporting_period_end: string | null;
  source_snapshot_ids: string[];
  source_assessment_ids: string[];
  source_plan_ids: string[];
  primary_snapshot_id: string | null;
  primary_assessment_id: string | null;
  primary_plan_id: string | null;
  summary_metrics: Record<string, unknown>;
  content_sha256: string;
  content_size_bytes: number;
  integrity_verified: boolean;
  retention_expires_at: string | null;
  created_by_actor_id: string | null;
  request_id: string;
  created_at: string;
}

export interface ExecutiveReportListResponse {
  items: ExecutiveReportSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface ReportCleanupResult {
  tenant_id: string;
  deleted_count: number;
  executed_at: string;
}

export interface DownloadedReportArtifact {
  blob: Blob;
  filename: string;
  mediaType: string;
  sha256Header: string | null;
  integrityMatchesClientDigest: boolean | null;
}

export type KeyBackendType = "env_master_key" | "aws_kms" | "hashicorp_vault" | "pkcs11_hsm";
export type KeyStatus = "active" | "rotated" | "retired";
export type VaultPolicyRequirement = "classical_allowed" | "hybrid_required" | "pqc_required";
export type VaultFileStatus = "active" | "deleted" | "expired";
export type VaultVersionStatus = "staging" | "completed" | "failed" | "deleted";
export type IntegrityCheckStatus =
  | "verified"
  | "corrupted"
  | "key_unavailable"
  | "missing_object";

export interface VaultCryptoCapabilities {
  cryptography_version: string;
  openssl_version: string;
  aes_256_gcm_supported: boolean;
  hkdf_sha256_supported: boolean;
  aes_kwp_supported: boolean;
  x25519_supported: boolean;
  ml_kem_768_supported: boolean;
  hybrid_x25519_mlkem768_supported: boolean;
  pqc_kem_provider_name: string | null;
  pqc_kem_provider_version: string | null;
}

export interface CreateVaultKeyRequest {
  key_alias: string;
  backend_type?: KeyBackendType;
  protection_mode?: "classical" | "hybrid" | "post_quantum";
  kem_algorithm?: string | null;
  external_key_uri?: string | null;
  request_id?: string | null;
}

export interface RotateVaultKeyRequest {
  protection_mode?: "classical" | "hybrid" | "post_quantum" | null;
  kem_algorithm?: string | null;
  rewrap_existing_versions?: boolean;
  request_id?: string | null;
}

export interface VaultKeyReferenceSummary {
  key_id: string;
  tenant_id: string;
  key_alias: string;
  key_version: number;
  is_active: boolean;
  status: KeyStatus;
  backend_type: KeyBackendType;
  protection_mode: CryptographicMode;
  wrap_algorithm: string;
  kem_algorithm: string | null;
  provider_name: string;
  provider_version: string;
  external_key_uri: string | null;
  public_key_fingerprint_sha256: string | null;
  dependent_version_count: number;
  created_by_actor_id: string | null;
  created_at: string;
  retired_at: string | null;
}

export interface VaultKeyRotationSummary {
  rotation_id: string;
  tenant_id: string;
  key_alias: string;
  from_key_id: string;
  to_key_id: string;
  from_version: number;
  to_version: number;
  rewrapped_versions_count: number;
  new_key: VaultKeyReferenceSummary;
  rotated_at: string;
}

export interface VaultFileVersionSummary {
  version_id: string;
  file_id: string;
  tenant_id: string;
  version_number: number;
  status: VaultVersionStatus;
  plaintext_size_bytes: number;
  ciphertext_size_bytes: number;
  plaintext_sha256: string;
  ciphertext_sha256: string;
  chunk_size_bytes: number;
  chunk_count: number;
  aead_algorithm: string;
  wrap_algorithm: string;
  kem_algorithm: string | null;
  kdf_algorithm: string;
  protection_mode: CryptographicMode;
  quantum_readiness: QuantumReadinessStatus;
  policy_requirement: VaultPolicyRequirement;
  key_reference_id: string;
  key_version: number;
  crypto_provider_name: string;
  crypto_provider_version: string;
  evidence_metadata: Record<string, unknown>;
  created_by_actor_id: string | null;
  request_id: string;
  created_at: string;
}

export interface VaultFileSummary {
  file_id: string;
  tenant_id: string;
  filename: string;
  content_type: string;
  status: VaultFileStatus;
  current_version_number: number;
  retention_expires_at: string | null;
  created_by_actor_id: string | null;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
  active_version: VaultFileVersionSummary | null;
}

export interface VaultKeyListResponse {
  items: VaultKeyReferenceSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface VaultFileListResponse {
  items: VaultFileSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface VaultVersionListResponse {
  items: VaultFileVersionSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface VaultIntegrityVerificationResult {
  file_id: string;
  version_id: string;
  version_number: number;
  status: IntegrityCheckStatus;
  ciphertext_digest_matched: boolean;
  aead_tags_verified: boolean;
  plaintext_digest_matched: boolean;
  verified_chunks: number;
  detail: string;
  verified_at: string;
}

export interface VaultRewrapResult {
  file_id: string;
  version_id: string;
  previous_key_id: string;
  new_key_id: string;
  new_key_version: number;
  protection_mode: CryptographicMode;
  quantum_readiness: QuantumReadinessStatus;
  rewrapped_at: string;
}

export interface VaultCleanupResponse {
  tenant_id: string;
  deleted_count: number;
}

export interface DownloadedVaultArtifact {
  blob: Blob;
  filename: string;
  mediaType: string;
  plaintextSha256Header: string | null;
  protectionModeHeader: string | null;
  integrityMatchesClientDigest: boolean | null;
}

// --- Secure Communications Engine ---

export type CommPolicyRequirement = "classical_allowed" | "hybrid_required" | "pqc_required";
export type ConversationStatus = "active" | "archived";
export type ParticipantRole = "owner" | "member" | "viewer";
export type ParticipantStatus = "active" | "removed";
export type CommSessionStatus = "active" | "rotated" | "expired" | "revoked";
export type MessageDeliveryStatus = "sent" | "delivered" | "acknowledged";
export type MessageDecryptionStatus = "verified" | "revoked_session";
export type CommKeyEventType = "established" | "rotated" | "revoked" | "expired";

export interface CommunicationCryptoCapabilities {
  cryptography_version: string;
  openssl_version: string;
  aes_256_gcm_supported: boolean;
  hkdf_sha256_supported: boolean;
  x25519_supported: boolean;
  ml_kem_768_supported: boolean;
  hybrid_x25519_mlkem768_supported: boolean;
  pqc_kem_provider_name: string | null;
  pqc_kem_provider_version: string | null;
  security_model: string;
  end_to_end_client_keys_managed: boolean;
}

export interface CreateConversationRequest {
  title: string;
  policy_requirement?: CommPolicyRequirement;
  retention_days?: number | null;
  initial_participant_actor_ids?: string[];
  request_id?: string | null;
}

export interface AddParticipantRequest {
  actor_id: string;
  role?: ParticipantRole;
  request_id?: string | null;
}

export interface EstablishSessionRequest {
  protection_mode: "classical" | "hybrid" | "post_quantum";
  key_exchange_algorithm?: string | null;
  ttl_seconds?: number;
  request_id?: string | null;
}

export interface RevokeSessionRequest {
  reason?: string;
  request_id?: string | null;
}

export interface SendEncryptedMessageRequest {
  body: string;
  content_type?: string;
  client_message_id?: string | null;
  request_id?: string | null;
}

export interface CommSessionSummary {
  session_id: string;
  conversation_id: string;
  tenant_id: string;
  key_epoch: number;
  is_active: boolean;
  status: CommSessionStatus;
  protection_mode: CryptographicMode;
  quantum_readiness: QuantumReadinessStatus;
  policy_requirement: CommPolicyRequirement;
  key_exchange_algorithm: string;
  aead_algorithm: string;
  kdf_algorithm: string;
  provider_name: string;
  provider_version: string;
  public_key_fingerprint_sha256: string;
  next_sequence_number: number;
  expires_at: string;
  revoked_at: string | null;
  revocation_reason: string | null;
  created_by_actor_id: string | null;
  created_at: string;
}

export interface ConversationSummary {
  conversation_id: string;
  tenant_id: string;
  title: string;
  status: ConversationStatus;
  policy_requirement: CommPolicyRequirement;
  retention_days: number | null;
  retention_expires_at: string | null;
  archived_at: string | null;
  participant_count: number;
  active_session: CommSessionSummary | null;
  created_by_actor_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface ConversationListResponse {
  items: ConversationSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface ParticipantSummary {
  participant_id: string;
  conversation_id: string;
  tenant_id: string;
  actor_id: string;
  role: ParticipantRole;
  status: ParticipantStatus;
  added_by_actor_id: string | null;
  removed_by_actor_id: string | null;
  joined_at: string;
  removed_at: string | null;
}

export interface ParticipantListResponse {
  items: ParticipantSummary[];
  limit: number;
  offset: number;
}

export interface CommSessionListResponse {
  items: CommSessionSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface CommKeyEventSummary {
  event_id: string;
  tenant_id: string;
  conversation_id: string;
  session_id: string;
  from_session_id: string | null;
  event_type: CommKeyEventType;
  protection_mode: CryptographicMode;
  key_exchange_algorithm: string;
  aead_algorithm: string;
  kdf_algorithm: string;
  provider_name: string;
  provider_version: string;
  actor_id: string | null;
  request_id: string;
  evidence_metadata: Record<string, unknown>;
  created_at: string;
}

export interface CommKeyEventListResponse {
  items: CommKeyEventSummary[];
  limit: number;
  offset: number;
}

export interface CommMessageSummary {
  message_id: string;
  conversation_id: string;
  tenant_id: string;
  session_id: string;
  key_epoch: number;
  sequence_number: number;
  sender_actor_id: string;
  content_type: string;
  body: string | null;
  decryption_status: MessageDecryptionStatus;
  protection_mode: CryptographicMode;
  quantum_readiness: QuantumReadinessStatus;
  key_exchange_algorithm: string;
  aead_algorithm: string;
  ciphertext_sha256: string;
  plaintext_sha256: string;
  delivery_status: MessageDeliveryStatus;
  acknowledged_acks: Record<string, string>;
  acknowledged_by_actor_id: string | null;
  acknowledged_at: string | null;
  client_message_id: string | null;
  request_id: string;
  created_at: string;
}

export interface CommMessageListResponse {
  items: CommMessageSummary[];
  total: number;
  limit: number;
  offset: number;
}

// --- Phase 9: Enterprise Administration & Governance ---

export type TenantStatus = "active" | "suspended" | "archived";
export type UserStatus = "invited" | "active" | "suspended" | "deactivated";
export type ApprovalRequestType =
  | "policy_update"
  | "tenant_suspension"
  | "tenant_archival"
  | "admin_role_assignment";
export type ApprovalStatus = "pending" | "approved" | "rejected" | "cancelled";

export interface AdminPrincipalContext {
  subject: string;
  tenant_id: string;
  roles: string[];
  permissions: string[];
}

export interface TenantQuotas {
  max_users: number;
  max_discovery_targets: number;
  max_active_conversations: number;
  max_vault_storage_bytes: number;
  max_monthly_assessments: number;
}

export interface TenantSecuritySettings {
  enforce_pqc_transition_gates: boolean;
  require_dual_control_for_policy_changes: boolean;
  require_mfa_for_admin_ops: boolean;
  allowed_idp_domains: string[];
}

export interface TenantSummary {
  record_id: string;
  tenant_id: string;
  display_name: string;
  organization_domain: string | null;
  status: TenantStatus;
  quotas: TenantQuotas;
  security_settings: TenantSecuritySettings;
  created_by_actor_id: string | null;
  suspended_at: string | null;
  archived_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface RegisterTenantRequest {
  display_name: string;
  organization_domain?: string | null;
  quotas?: TenantQuotas;
  security_settings?: TenantSecuritySettings;
  request_id?: string;
}

export interface UpdateTenantConfigRequest {
  display_name?: string | null;
  organization_domain?: string | null;
  quotas?: TenantQuotas | null;
  security_settings?: TenantSecuritySettings | null;
  request_id?: string;
}

export interface TenantLifecycleRequest {
  target_status: TenantStatus;
  reason: string;
  request_id?: string;
}

export interface AdminUserSummary {
  user_id: string;
  tenant_id: string;
  subject: string;
  email: string;
  display_name: string;
  identity_provider: string;
  department: string | null;
  status: UserStatus;
  roles: string[];
  effective_permissions: string[];
  tokens_revoked_before: string | null;
  invited_by_actor_id: string | null;
  activated_at: string | null;
  suspended_at: string | null;
  deactivated_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AdminUserListResponse {
  items: AdminUserSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface InviteUserRequest {
  subject: string;
  email: string;
  display_name: string;
  identity_provider?: string;
  department?: string | null;
  activate_immediately?: boolean;
  request_id?: string;
}

export interface UserLifecycleRequest {
  target_status: "active" | "suspended" | "deactivated";
  reason: string;
  revoke_active_sessions?: boolean;
  request_id?: string;
}

export interface RoleSummary {
  role_id: string;
  tenant_id: string;
  role_name: string;
  description: string;
  is_system: boolean;
  is_admin_role: boolean;
  inherits_from_role_id: string | null;
  direct_permissions: string[];
  effective_permissions: string[];
  created_by_actor_id: string | null;
  created_at: string;
}

export interface RoleListResponse {
  items: RoleSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface CreateRoleRequest {
  role_name: string;
  description: string;
  permissions: string[];
  inherits_from_role_id?: string | null;
  is_admin_role?: boolean;
  request_id?: string;
}

export interface AssignRoleRequest {
  role_id: string;
  justification: string;
  request_id?: string;
}

export interface UserRoleAssignmentSummary {
  assignment_id: string;
  tenant_id: string;
  user_id: string;
  role_id: string;
  role_name: string;
  status: string;
  justification: string;
  assigned_by_actor_id: string | null;
  revoked_by_actor_id: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface EnterpriseSecurityPolicyConfig {
  minimum_protection_mode: CryptographicMode;
  crypto_engine_policy_name: string;
  hndl_critical_threshold: number;
  hndl_high_threshold: number;
  migration_require_approval_for_execution: boolean;
  migration_block_silent_downgrade: boolean;
  vault_policy_requirement: VaultPolicyRequirement;
  vault_max_retention_days: number;
  vault_max_file_bytes: number;
  communications_policy_requirement: CommPolicyRequirement;
  communications_max_epoch_ttl_seconds: number;
  auth_max_grant_ttl_seconds: number;
  require_mfa_for_sensitive_admin_ops: boolean;
}

export interface EnterprisePolicySummary {
  policy_id: string;
  tenant_id: string;
  policy_name: string;
  version_number: number;
  is_active: boolean;
  config: EnterpriseSecurityPolicyConfig;
  change_summary: string;
  created_by_actor_id: string | null;
  approved_by_actor_id: string | null;
  approval_request_id: string | null;
  request_id: string;
  created_at: string;
}

export interface EnterprisePolicyListResponse {
  items: EnterprisePolicySummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface UpsertEnterprisePolicyRequest {
  policy_name: string;
  expected_version?: number | null;
  config: EnterpriseSecurityPolicyConfig;
  change_summary: string;
  request_id?: string;
}

export interface ApprovalRequestSummary {
  approval_id: string;
  tenant_id: string;
  request_type: ApprovalRequestType;
  target_resource_type: string;
  target_resource_id: string;
  expected_policy_version: number | null;
  proposed_changes: Record<string, unknown>;
  rationale: string;
  status: ApprovalStatus;
  requester_actor_id: string;
  approver_actor_id: string | null;
  decision_rationale: string | null;
  decision_digest_sha256: string | null;
  decided_at: string | null;
  executed_at: string | null;
  request_id: string;
  created_at: string;
}

export interface ApprovalRequestListResponse {
  items: ApprovalRequestSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface CreateApprovalRequest {
  request_type: ApprovalRequestType;
  target_resource_type: string;
  target_resource_id: string;
  expected_policy_version?: number | null;
  proposed_changes: Record<string, unknown>;
  rationale: string;
  request_id?: string;
}

export interface DecideApprovalRequest {
  decision: "approved" | "rejected";
  decision_rationale: string;
  request_id?: string;
}

export interface AdminActivityEventSummary {
  event_id: string;
  tenant_id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  actor_id: string | null;
  request_id: string;
  details: Record<string, unknown>;
  event_hash_sha256: string;
  created_at: string;
}

export interface AdminActivityEventListResponse {
  items: AdminActivityEventSummary[];
  total: number;
  limit: number;
  offset: number;
}
