import type {
  AddParticipantRequest,
  AdminActivityEventListResponse,
  AdminPrincipalContext,
  AdminUserListResponse,
  AdminUserSummary,
  ApprovalRequestListResponse,
  ApprovalRequestSummary,
  ApprovalRequestType,
  ApprovalStatus,
  AssetAnalyticsResponse,
  AssignRoleRequest,
  CommKeyEventListResponse,
  CommMessageListResponse,
  CommMessageSummary,
  CommSessionListResponse,
  CommSessionSummary,
  CommunicationCryptoCapabilities,
  ConversationListResponse,
  ConversationStatus,
  ConversationSummary,
  CreateApprovalRequest,
  CreateConversationRequest,
  CreateExecutiveReportRequest,
  CreateRoleRequest,
  CreateVaultKeyRequest,
  DashboardSummaryResponse,
  DashboardTrendsResponse,
  DecideApprovalRequest,
  DownloadedReportArtifact,
  DownloadedVaultArtifact,
  EnterprisePolicyListResponse,
  EnterprisePolicySummary,
  ErrorResponse,
  EstablishSessionRequest,
  ExecutiveReportListResponse,
  ExecutiveReportSummary,
  InviteUserRequest,
  MigrationAnalyticsResponse,
  ParticipantListResponse,
  ParticipantSummary,
  ReadinessResponse,
  RegisterTenantRequest,
  ReportCleanupResult,
  RevokeSessionRequest,
  RiskAnalyticsResponse,
  RoleListResponse,
  RoleSummary,
  RotateVaultKeyRequest,
  SendEncryptedMessageRequest,
  TenantLifecycleRequest,
  TenantSummary,
  UpdateTenantConfigRequest,
  UpsertEnterprisePolicyRequest,
  UserLifecycleRequest,
  UserRoleAssignmentSummary,
  UserStatus,
  VaultCleanupResponse,
  VaultCryptoCapabilities,
  VaultFileListResponse,
  VaultFileSummary,
  VaultIntegrityVerificationResult,
  VaultKeyListResponse,
  VaultKeyReferenceSummary,
  VaultKeyRotationSummary,
  VaultPolicyRequirement,
  VaultRewrapResult,
  VaultVersionListResponse,
} from "../types/api";

const API_BASE_URL =
  (import.meta as { env?: { VITE_API_BASE_URL?: string } }).env?.VITE_API_BASE_URL ?? "/api/v1";

/** In-memory bearer token (never stored in localStorage or hardcoded). */
let inMemoryBearerToken: string | null = null;

export function setAuthToken(token: string | null): void {
  const cleaned = token?.trim() ?? "";
  inMemoryBearerToken = cleaned.length > 0 ? cleaned : null;
}

export function getAuthToken(): string | null {
  return inMemoryBearerToken;
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId?: string;

  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

function buildAuthHeaders(tokenOverride?: string | null): Record<string, string> {
  const effectiveToken = tokenOverride ?? inMemoryBearerToken;
  if (!effectiveToken) {
    return {};
  }
  return { Authorization: `Bearer ${effectiveToken}` };
}

async function parseErrorResponse(response: Response): Promise<ApiClientError> {
  let parsed: ErrorResponse | null = null;
  try {
    parsed = (await response.json()) as ErrorResponse;
  } catch {
    parsed = null;
  }
  return new ApiClientError(
    response.status,
    parsed?.error?.code ?? `HTTP_${response.status}`,
    parsed?.error?.message ?? (response.statusText || "Request failed"),
    parsed?.error?.request_id,
  );
}

export async function apiRequest<T>(
  path: string,
  init?: RequestInit & { token?: string | null },
): Promise<T> {
  const { token, ...fetchInit } = init ?? {};
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...fetchInit,
    headers: {
      Accept: "application/json",
      ...(fetchInit.body ? { "Content-Type": "application/json" } : {}),
      ...buildAuthHeaders(token),
      ...fetchInit.headers,
    },
  });

  if (!response.ok) {
    throw await parseErrorResponse(response);
  }

  return (await response.json()) as T;
}

export function fetchReadiness(): Promise<ReadinessResponse> {
  return apiRequest<ReadinessResponse>("/health/ready");
}

export function fetchDashboardSummary(token?: string | null): Promise<DashboardSummaryResponse> {
  return apiRequest<DashboardSummaryResponse>("/dashboard/summary", { token });
}

export function fetchAssetAnalytics(
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<AssetAnalyticsResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<AssetAnalyticsResponse>(`/dashboard/analytics/assets?${params.toString()}`, {
    token,
  });
}

export function fetchRiskAnalytics(
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<RiskAnalyticsResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<RiskAnalyticsResponse>(`/dashboard/analytics/risk?${params.toString()}`, {
    token,
  });
}

export function fetchMigrationAnalytics(
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<MigrationAnalyticsResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<MigrationAnalyticsResponse>(
    `/dashboard/analytics/migration?${params.toString()}`,
    { token },
  );
}

export function fetchDashboardTrends(
  days = 90,
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<DashboardTrendsResponse> {
  const params = new URLSearchParams({
    days: String(days),
    limit: String(limit),
    offset: String(offset),
  });
  return apiRequest<DashboardTrendsResponse>(`/dashboard/trends?${params.toString()}`, {
    token,
  });
}

export function createExecutiveReport(
  payload: CreateExecutiveReportRequest,
  token?: string | null,
): Promise<ExecutiveReportSummary> {
  return apiRequest<ExecutiveReportSummary>("/reports", {
    method: "POST",
    body: JSON.stringify(payload),
    token,
  });
}

export function listExecutiveReports(
  limit = 20,
  offset = 0,
  token?: string | null,
): Promise<ExecutiveReportListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<ExecutiveReportListResponse>(`/reports?${params.toString()}`, { token });
}

export function getExecutiveReport(
  reportId: string,
  token?: string | null,
): Promise<ExecutiveReportSummary> {
  return apiRequest<ExecutiveReportSummary>(`/reports/${encodeURIComponent(reportId)}`, { token });
}

export function cleanupExpiredReports(token?: string | null): Promise<ReportCleanupResult> {
  return apiRequest<ReportCleanupResult>("/reports/cleanup", {
    method: "POST",
    token,
  });
}

function extractFilename(contentDisposition: string | null, fallbackId: string): string {
  if (contentDisposition) {
    const match = /filename="([^"]+)"/i.exec(contentDisposition);
    if (match?.[1]) {
      return match[1].replace(/[/\\]/g, "_");
    }
  }
  return `qshield-executive-report-${fallbackId}`;
}

async function computeSha256Hex(buffer: ArrayBuffer): Promise<string | null> {
  if (typeof globalThis.crypto?.subtle === "undefined") {
    return null;
  }
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function downloadExecutiveReport(
  reportId: string,
  token?: string | null,
): Promise<DownloadedReportArtifact> {
  const response = await fetch(
    `${API_BASE_URL}/reports/${encodeURIComponent(reportId)}/download`,
    {
      headers: {
        ...buildAuthHeaders(token),
      },
    },
  );
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }

  const sha256Header = response.headers.get("X-Report-SHA256");
  const mediaType = response.headers.get("Content-Type") ?? "application/octet-stream";
  const filename = extractFilename(response.headers.get("Content-Disposition"), reportId);
  const buffer = await response.arrayBuffer();
  const actualDigest = await computeSha256Hex(buffer);
  const integrityMatchesClientDigest =
    sha256Header && actualDigest ? sha256Header.toLowerCase() === actualDigest.toLowerCase() : null;

  return {
    blob: new Blob([buffer], { type: mediaType }),
    filename,
    mediaType,
    sha256Header,
    integrityMatchesClientDigest,
  };
}

// --- Secure File Vault API Clients ---

export function fetchVaultCapabilities(token?: string | null): Promise<VaultCryptoCapabilities> {
  return apiRequest<VaultCryptoCapabilities>("/vault/capabilities", { token });
}

export function createVaultKey(
  payload: CreateVaultKeyRequest,
  token?: string | null,
): Promise<VaultKeyReferenceSummary> {
  return apiRequest<VaultKeyReferenceSummary>("/vault/keys", {
    method: "POST",
    body: JSON.stringify(payload),
    token,
  });
}

export function listVaultKeys(
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<VaultKeyListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<VaultKeyListResponse>(`/vault/keys?${params.toString()}`, { token });
}

export function rotateVaultKey(
  keyAlias: string,
  payload: RotateVaultKeyRequest,
  token?: string | null,
): Promise<VaultKeyRotationSummary> {
  return apiRequest<VaultKeyRotationSummary>(
    `/vault/keys/${encodeURIComponent(keyAlias)}/rotate`,
    {
      method: "POST",
      body: JSON.stringify(payload),
      token,
    },
  );
}

export function retireVaultKey(
  keyId: string,
  token?: string | null,
): Promise<VaultKeyReferenceSummary> {
  return apiRequest<VaultKeyReferenceSummary>(`/vault/keys/${encodeURIComponent(keyId)}/retire`, {
    method: "POST",
    token,
  });
}

export async function uploadVaultFile(
  file: Blob,
  opts: {
    filename: string;
    contentType?: string;
    keyAlias?: string;
    policyRequirement?: VaultPolicyRequirement;
    retentionDays?: number | null;
    fileId?: string | null;
  },
  onProgress?: (percent: number) => void,
  token?: string | null,
): Promise<VaultFileSummary> {
  const params = new URLSearchParams({
    filename: opts.filename,
    content_type: opts.contentType ?? "application/octet-stream",
    key_alias: opts.keyAlias ?? "default-vault-kek",
    policy_requirement: opts.policyRequirement ?? "classical_allowed",
  });
  if (opts.retentionDays !== undefined && opts.retentionDays !== null) {
    params.set("retention_days", String(opts.retentionDays));
  }
  if (opts.fileId) {
    params.set("file_id", opts.fileId);
  }
  const url = `${API_BASE_URL}/vault/files?${params.toString()}`;
  const effectiveToken = token ?? inMemoryBearerToken;

  if (typeof XMLHttpRequest !== "undefined") {
    return new Promise<VaultFileSummary>((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", url);
      xhr.setRequestHeader("Accept", "application/json");
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      if (effectiveToken) {
        xhr.setRequestHeader("Authorization", `Bearer ${effectiveToken}`);
      }
      xhr.upload.onprogress = (ev) => {
        if (onProgress && ev.lengthComputable && ev.total > 0) {
          onProgress(Math.min(100, Math.round((ev.loaded / ev.total) * 100)));
        }
      };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            resolve(JSON.parse(xhr.responseText) as VaultFileSummary);
          } catch {
            reject(new ApiClientError(xhr.status, "INVALID_RESPONSE", "Invalid Vault JSON response."));
          }
          return;
        }
        try {
          const parsed = JSON.parse(xhr.responseText) as ErrorResponse;
          reject(
            new ApiClientError(
              xhr.status,
              parsed?.error?.code ?? `HTTP_${xhr.status}`,
              parsed?.error?.message ?? xhr.statusText,
              parsed?.error?.request_id,
            ),
          );
        } catch {
          reject(new ApiClientError(xhr.status, `HTTP_${xhr.status}`, xhr.statusText || "Upload failed"));
        }
      };
      xhr.onerror = () => {
        reject(new ApiClientError(0, "NETWORK_ERROR", "Vault upload network error."));
      };
      xhr.send(file);
    });
  }

  // Fallback for Node test environments without XMLHttpRequest
  const response = await fetch(url, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/octet-stream",
      ...buildAuthHeaders(token),
    },
    body: file,
  });
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }
  onProgress?.(100);
  return (await response.json()) as VaultFileSummary;
}

export function listVaultFiles(
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<VaultFileListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<VaultFileListResponse>(`/vault/files?${params.toString()}`, { token });
}

export function listVaultFileVersions(
  fileId: string,
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<VaultVersionListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<VaultVersionListResponse>(
    `/vault/files/${encodeURIComponent(fileId)}/versions?${params.toString()}`,
    { token },
  );
}

export function verifyVaultFile(
  fileId: string,
  token?: string | null,
): Promise<VaultIntegrityVerificationResult> {
  return apiRequest<VaultIntegrityVerificationResult>(
    `/vault/files/${encodeURIComponent(fileId)}/verify`,
    { method: "POST", token },
  );
}

export function rewrapVaultFile(
  fileId: string,
  token?: string | null,
): Promise<VaultRewrapResult> {
  return apiRequest<VaultRewrapResult>(
    `/vault/files/${encodeURIComponent(fileId)}/rewrap`,
    { method: "POST", token },
  );
}

export function deleteVaultFile(
  fileId: string,
  token?: string | null,
): Promise<VaultFileSummary> {
  return apiRequest<VaultFileSummary>(`/vault/files/${encodeURIComponent(fileId)}`, {
    method: "DELETE",
    token,
  });
}

export function cleanupExpiredVaultFiles(
  token?: string | null,
): Promise<VaultCleanupResponse> {
  return apiRequest<VaultCleanupResponse>("/vault/files/cleanup-expired", {
    method: "POST",
    token,
  });
}

export async function downloadVaultFile(
  fileId: string,
  versionNumber?: number,
  token?: string | null,
): Promise<DownloadedVaultArtifact> {
  const suffix = versionNumber ? `?version_number=${versionNumber}` : "";
  const response = await fetch(
    `${API_BASE_URL}/vault/files/${encodeURIComponent(fileId)}/download${suffix}`,
    {
      headers: {
        ...buildAuthHeaders(token),
      },
    },
  );
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }
  const plaintextSha256Header = response.headers.get("X-Vault-Plaintext-SHA256");
  const protectionModeHeader = response.headers.get("X-Vault-Protection-Mode");
  const mediaType = response.headers.get("Content-Type") ?? "application/octet-stream";
  const filename = extractFilename(response.headers.get("Content-Disposition"), fileId);
  const buffer = await response.arrayBuffer();
  const actualDigest = await computeSha256Hex(buffer);
  const integrityMatchesClientDigest =
    plaintextSha256Header && actualDigest
      ? plaintextSha256Header.toLowerCase() === actualDigest.toLowerCase()
      : null;

  return {
    blob: new Blob([buffer], { type: mediaType }),
    filename,
    mediaType,
    plaintextSha256Header,
    protectionModeHeader,
    integrityMatchesClientDigest,
  };
}

// --- Secure Communications API Clients ---

export function fetchCommCapabilities(
  token?: string | null,
): Promise<CommunicationCryptoCapabilities> {
  return apiRequest<CommunicationCryptoCapabilities>("/communications/capabilities", { token });
}

export function createConversation(
  payload: CreateConversationRequest,
  token?: string | null,
): Promise<ConversationSummary> {
  return apiRequest<ConversationSummary>("/communications/conversations", {
    method: "POST",
    body: JSON.stringify(payload),
    token,
  });
}

export function listConversations(
  limit = 20,
  offset = 0,
  status?: ConversationStatus | null,
  token?: string | null,
): Promise<ConversationListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (status) {
    params.set("status", status);
  }
  return apiRequest<ConversationListResponse>(`/communications/conversations?${params.toString()}`, {
    token,
  });
}

export function archiveConversation(
  conversationId: string,
  token?: string | null,
): Promise<ConversationSummary> {
  return apiRequest<ConversationSummary>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/archive`,
    { method: "POST", token },
  );
}

export function listCommParticipants(
  conversationId: string,
  limit = 100,
  offset = 0,
  token?: string | null,
): Promise<ParticipantListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<ParticipantListResponse>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/participants?${params.toString()}`,
    { token },
  );
}

export function addCommParticipant(
  conversationId: string,
  payload: AddParticipantRequest,
  token?: string | null,
): Promise<ParticipantSummary> {
  return apiRequest<ParticipantSummary>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/participants`,
    { method: "POST", body: JSON.stringify(payload), token },
  );
}

export function removeCommParticipant(
  conversationId: string,
  actorId: string,
  token?: string | null,
): Promise<ParticipantSummary> {
  return apiRequest<ParticipantSummary>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/participants/${encodeURIComponent(actorId)}`,
    { method: "DELETE", token },
  );
}

export function establishCommSession(
  conversationId: string,
  payload: EstablishSessionRequest,
  token?: string | null,
): Promise<CommSessionSummary> {
  return apiRequest<CommSessionSummary>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/sessions`,
    { method: "POST", body: JSON.stringify(payload), token },
  );
}

export function rotateCommSession(
  conversationId: string,
  payload: EstablishSessionRequest,
  token?: string | null,
): Promise<CommSessionSummary> {
  return apiRequest<CommSessionSummary>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/sessions/rotate`,
    { method: "POST", body: JSON.stringify(payload), token },
  );
}

export function revokeCommSession(
  conversationId: string,
  sessionId: string,
  payload: RevokeSessionRequest = {},
  token?: string | null,
): Promise<CommSessionSummary> {
  return apiRequest<CommSessionSummary>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/sessions/${encodeURIComponent(sessionId)}/revoke`,
    { method: "POST", body: JSON.stringify(payload), token },
  );
}

export function listCommSessions(
  conversationId: string,
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<CommSessionListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<CommSessionListResponse>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/sessions?${params.toString()}`,
    { token },
  );
}

export function listCommKeyEvents(
  conversationId: string,
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<CommKeyEventListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<CommKeyEventListResponse>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/key-events?${params.toString()}`,
    { token },
  );
}

export function sendCommMessage(
  conversationId: string,
  payload: SendEncryptedMessageRequest,
  token?: string | null,
): Promise<CommMessageSummary> {
  return apiRequest<CommMessageSummary>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/messages`,
    { method: "POST", body: JSON.stringify(payload), token },
  );
}

export function listCommMessages(
  conversationId: string,
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<CommMessageListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<CommMessageListResponse>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/messages?${params.toString()}`,
    { token },
  );
}

export function acknowledgeCommMessage(
  conversationId: string,
  messageId: string,
  token?: string | null,
): Promise<CommMessageSummary> {
  return apiRequest<CommMessageSummary>(
    `/communications/conversations/${encodeURIComponent(conversationId)}/messages/${encodeURIComponent(messageId)}/acknowledge`,
    { method: "POST", token },
  );
}

// --- Enterprise Administration & Governance ---

export function fetchAdminPrincipal(token?: string | null): Promise<AdminPrincipalContext> {
  return apiRequest<AdminPrincipalContext>("/admin/me", { token });
}

export function fetchCanonicalPermissions(
  token?: string | null,
): Promise<{ permissions: string[] }> {
  return apiRequest<{ permissions: string[] }>("/admin/permissions", { token });
}

export function registerAdminTenant(
  payload: RegisterTenantRequest,
  token?: string | null,
): Promise<TenantSummary> {
  return apiRequest<TenantSummary>("/admin/tenants", {
    method: "POST",
    body: JSON.stringify(payload),
    token,
  });
}

export function fetchMyTenant(token?: string | null): Promise<TenantSummary> {
  return apiRequest<TenantSummary>("/admin/tenants/me", { token });
}

export function updateMyTenant(
  payload: UpdateTenantConfigRequest,
  token?: string | null,
): Promise<TenantSummary> {
  return apiRequest<TenantSummary>("/admin/tenants/me", {
    method: "PATCH",
    body: JSON.stringify(payload),
    token,
  });
}

export function transitionTenantLifecycle(
  payload: TenantLifecycleRequest,
  token?: string | null,
): Promise<TenantSummary> {
  return apiRequest<TenantSummary>("/admin/tenants/me/lifecycle", {
    method: "POST",
    body: JSON.stringify(payload),
    token,
  });
}

export function inviteAdminUser(
  payload: InviteUserRequest,
  token?: string | null,
): Promise<AdminUserSummary> {
  return apiRequest<AdminUserSummary>("/admin/users/invite", {
    method: "POST",
    body: JSON.stringify(payload),
    token,
  });
}

export function listAdminUsers(
  options: { status?: UserStatus; limit?: number; offset?: number } = {},
  token?: string | null,
): Promise<AdminUserListResponse> {
  const params = new URLSearchParams({
    limit: String(options.limit ?? 50),
    offset: String(options.offset ?? 0),
  });
  if (options.status) params.set("status", options.status);
  return apiRequest<AdminUserListResponse>(`/admin/users?${params.toString()}`, { token });
}

export function transitionAdminUserLifecycle(
  userId: string,
  payload: UserLifecycleRequest,
  token?: string | null,
): Promise<AdminUserSummary> {
  return apiRequest<AdminUserSummary>(`/admin/users/${encodeURIComponent(userId)}/lifecycle`, {
    method: "POST",
    body: JSON.stringify(payload),
    token,
  });
}

export function revokeAdminUserSessions(
  userId: string,
  reason: string,
  token?: string | null,
): Promise<AdminUserSummary> {
  return apiRequest<AdminUserSummary>(
    `/admin/users/${encodeURIComponent(userId)}/revoke-sessions`,
    { method: "POST", body: JSON.stringify({ reason }), token },
  );
}

export function createAdminRole(
  payload: CreateRoleRequest,
  token?: string | null,
): Promise<RoleSummary> {
  return apiRequest<RoleSummary>("/admin/roles", {
    method: "POST",
    body: JSON.stringify(payload),
    token,
  });
}

export function listAdminRoles(
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<RoleListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<RoleListResponse>(`/admin/roles?${params.toString()}`, { token });
}

export function assignUserRole(
  userId: string,
  payload: AssignRoleRequest,
  token?: string | null,
): Promise<UserRoleAssignmentSummary> {
  return apiRequest<UserRoleAssignmentSummary>(
    `/admin/users/${encodeURIComponent(userId)}/roles`,
    { method: "POST", body: JSON.stringify(payload), token },
  );
}

export function revokeUserRole(
  userId: string,
  roleId: string,
  reason: string,
  token?: string | null,
): Promise<UserRoleAssignmentSummary> {
  const params = new URLSearchParams({ reason });
  return apiRequest<UserRoleAssignmentSummary>(
    `/admin/users/${encodeURIComponent(userId)}/roles/${encodeURIComponent(roleId)}?${params.toString()}`,
    { method: "DELETE", token },
  );
}

export function upsertEnterprisePolicy(
  payload: UpsertEnterprisePolicyRequest,
  token?: string | null,
): Promise<EnterprisePolicySummary> {
  return apiRequest<EnterprisePolicySummary>("/admin/policies", {
    method: "POST",
    body: JSON.stringify(payload),
    token,
  });
}

export function listEnterprisePolicies(
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<EnterprisePolicyListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<EnterprisePolicyListResponse>(`/admin/policies?${params.toString()}`, {
    token,
  });
}

export function createAdminApproval(
  payload: CreateApprovalRequest,
  token?: string | null,
): Promise<ApprovalRequestSummary> {
  return apiRequest<ApprovalRequestSummary>("/admin/approvals", {
    method: "POST",
    body: JSON.stringify(payload),
    token,
  });
}

export function listAdminApprovals(
  options: {
    status?: ApprovalStatus;
    requestType?: ApprovalRequestType;
    limit?: number;
    offset?: number;
  } = {},
  token?: string | null,
): Promise<ApprovalRequestListResponse> {
  const params = new URLSearchParams({
    limit: String(options.limit ?? 50),
    offset: String(options.offset ?? 0),
  });
  if (options.status) params.set("status", options.status);
  if (options.requestType) params.set("request_type", options.requestType);
  return apiRequest<ApprovalRequestListResponse>(`/admin/approvals?${params.toString()}`, {
    token,
  });
}

export function decideAdminApproval(
  approvalId: string,
  payload: DecideApprovalRequest,
  token?: string | null,
): Promise<ApprovalRequestSummary> {
  return apiRequest<ApprovalRequestSummary>(
    `/admin/approvals/${encodeURIComponent(approvalId)}/decide`,
    { method: "POST", body: JSON.stringify(payload), token },
  );
}

export function listAdminActivity(
  limit = 50,
  offset = 0,
  token?: string | null,
): Promise<AdminActivityEventListResponse> {
  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  return apiRequest<AdminActivityEventListResponse>(`/admin/activity?${params.toString()}`, {
    token,
  });
}
