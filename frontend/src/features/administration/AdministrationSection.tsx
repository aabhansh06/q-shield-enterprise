import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  ApiClientError,
  assignUserRole,
  createAdminApproval,
  createAdminRole,
  decideAdminApproval,
  fetchAdminPrincipal,
  fetchCanonicalPermissions,
  fetchMyTenant,
  inviteAdminUser,
  listAdminActivity,
  listAdminApprovals,
  listAdminRoles,
  listAdminUsers,
  listEnterprisePolicies,
  registerAdminTenant,
  revokeAdminUserSessions,
  revokeUserRole,
  transitionAdminUserLifecycle,
  transitionTenantLifecycle,
  updateMyTenant,
  upsertEnterprisePolicy,
} from "../../services/apiClient";
import type {
  AdminActivityEventSummary,
  AdminPrincipalContext,
  AdminUserSummary,
  ApprovalRequestSummary,
  ApprovalRequestType,
  CommPolicyRequirement,
  CryptographicMode,
  EnterprisePolicySummary,
  RoleSummary,
  TenantStatus,
  TenantSummary,
  VaultPolicyRequirement,
} from "../../types/api";

type AdminSubTab = "tenant" | "users" | "roles" | "policies" | "approvals" | "activity";

export interface AdministrationInitialState {
  activeSubTab?: AdminSubTab;
  principal?: AdminPrincipalContext | null;
  tenant?: TenantSummary | null;
  users?: AdminUserSummary[];
  usersTotal?: number;
  roles?: RoleSummary[];
  rolesTotal?: number;
  permissionCatalog?: string[];
  policies?: EnterprisePolicySummary[];
  approvals?: ApprovalRequestSummary[];
  activity?: AdminActivityEventSummary[];
  loading?: boolean;
  errorMsg?: string | null;
  statusMsg?: string | null;
}

function formatAdminError(err: unknown, hint: string, fallback: string): string {
  if (err instanceof ApiClientError) {
    if (err.status === 401) return `Authentication required: ${err.message}`;
    if (err.status === 403) return `Permission denied (${hint}): ${err.message}`;
    return `${err.code}: ${err.message}`;
  }
  return fallback;
}

export function AdministrationSection({
  initialState,
  refreshNonce = 0,
}: {
  initialState?: AdministrationInitialState;
  refreshNonce?: number;
}) {
  const [subTab, setSubTab] = useState<AdminSubTab>(initialState?.activeSubTab ?? "tenant");
  const [principal, setPrincipal] = useState<AdminPrincipalContext | null>(
    initialState?.principal ?? null,
  );
  const [tenant, setTenant] = useState<TenantSummary | null>(initialState?.tenant ?? null);
  const [tenantNotRegistered, setTenantNotRegistered] = useState(false);

  const [users, setUsers] = useState<AdminUserSummary[]>(initialState?.users ?? []);
  const [usersTotal, setUsersTotal] = useState<number>(initialState?.usersTotal ?? 0);
  const [roles, setRoles] = useState<RoleSummary[]>(initialState?.roles ?? []);
  const [rolesTotal, setRolesTotal] = useState<number>(initialState?.rolesTotal ?? 0);
  const [permissionCatalog, setPermissionCatalog] = useState<string[]>(
    initialState?.permissionCatalog ?? [],
  );
  const [policies, setPolicies] = useState<EnterprisePolicySummary[]>(initialState?.policies ?? []);
  const [approvals, setApprovals] = useState<ApprovalRequestSummary[]>(
    initialState?.approvals ?? [],
  );
  const [activity, setActivity] = useState<AdminActivityEventSummary[]>(
    initialState?.activity ?? [],
  );

  const [loading, setLoading] = useState<boolean>(initialState?.loading ?? false);
  const [busy, setBusy] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(initialState?.errorMsg ?? null);
  const [statusMsg, setStatusMsg] = useState<string | null>(initialState?.statusMsg ?? null);

  // Forms
  const [tenantDisplayName, setTenantDisplayName] = useState("");
  const [tenantDomain, setTenantDomain] = useState("");
  const [tenantMaxUsers, setTenantMaxUsers] = useState("500");
  const [tenantDualControl, setTenantDualControl] = useState(true);
  const [tenantReason, setTenantReason] = useState("");

  const [inviteSubject, setInviteSubject] = useState("");
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteName, setInviteName] = useState("");
  const [inviteDept, setInviteDept] = useState("");
  const [inviteActivate, setInviteActivate] = useState(true);
  const [userActionReason, setUserActionReason] = useState("Administrative security action");
  const [assignTargetUserId, setAssignTargetUserId] = useState("");
  const [assignRoleId, setAssignRoleId] = useState("");

  const [newRoleName, setNewRoleName] = useState("");
  const [newRoleDesc, setNewRoleDesc] = useState("");
  const [newRoleParentId, setNewRoleParentId] = useState("");
  const [newRoleIsAdmin, setNewRoleIsAdmin] = useState(false);
  const [selectedRolePerms, setSelectedRolePerms] = useState<string[]>([
    "reporting:dashboard:read",
  ]);

  const [policyName, setPolicyName] = useState("enterprise-security-baseline");
  const [policyMinMode, setPolicyMinMode] = useState<CryptographicMode>("hybrid");
  const [vaultReq, setVaultReq] = useState<VaultPolicyRequirement>("hybrid_required");
  const [commReq, setCommReq] = useState<CommPolicyRequirement>("hybrid_required");
  const [hndlCritical, setHndlCritical] = useState("80");
  const [hndlHigh, setHndlHigh] = useState("60");
  const [policySummaryText, setPolicySummaryText] = useState("Enforce PQC-ready baseline");

  const [approvalType, setApprovalType] = useState<ApprovalRequestType>("policy_update");
  const [approvalTargetId, setApprovalTargetId] = useState("enterprise-security-baseline");
  const [approvalRationale, setApprovalRationale] = useState("");
  const [decisionRationale, setDecisionRationale] = useState(
    "Verified against PQC governance policy",
  );

  const perms = new Set(principal?.permissions ?? []);
  const hasPerm = (p: string): boolean => perms.has(p);

  const loadWorkspace = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const me = await fetchAdminPrincipal();
      setPrincipal(me);
      const myPerms = new Set(me.permissions);

      const tasks: Promise<void>[] = [];
      if (myPerms.has("admin:tenant:read")) {
        tasks.push(
          fetchMyTenant()
            .then((t) => {
              setTenant(t);
              setTenantNotRegistered(false);
              setTenantDisplayName(t.display_name);
              setTenantDomain(t.organization_domain ?? "");
              setTenantMaxUsers(String(t.quotas.max_users));
              setTenantDualControl(t.security_settings.require_dual_control_for_policy_changes);
            })
            .catch((err) => {
              if (err instanceof ApiClientError && err.status === 404) {
                setTenant(null);
                setTenantNotRegistered(true);
              } else {
                throw err;
              }
            }),
        );
      }
      if (myPerms.has("admin:user:read")) {
        tasks.push(
          listAdminUsers({ limit: 50, offset: 0 }).then((res) => {
            setUsers(res.items);
            setUsersTotal(res.total);
          }),
        );
      }
      if (myPerms.has("admin:role:read")) {
        tasks.push(
          listAdminRoles(50, 0).then((res) => {
            setRoles(res.items);
            setRolesTotal(res.total);
          }),
        );
        tasks.push(
          fetchCanonicalPermissions().then((res) => {
            setPermissionCatalog(res.permissions);
          }),
        );
      }
      if (myPerms.has("admin:policy:read")) {
        tasks.push(
          listEnterprisePolicies(50, 0).then((res) => {
            setPolicies(res.items);
          }),
        );
      }
      if (myPerms.has("admin:approval:read")) {
        tasks.push(
          listAdminApprovals({ limit: 50, offset: 0 }).then((res) => {
            setApprovals(res.items);
          }),
        );
      }
      if (myPerms.has("admin:activity:read")) {
        tasks.push(
          listAdminActivity(50, 0).then((res) => {
            setActivity(res.items);
          }),
        );
      }
      await Promise.all(tasks);
    } catch (err) {
      setErrorMsg(
        formatAdminError(
          err,
          "authenticated JWT required",
          "Failed to load Enterprise Administration workspace.",
        ),
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (initialState !== undefined) return;
    void loadWorkspace();
  }, [initialState, loadWorkspace, refreshNonce]);

  async function handleRegisterTenant(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const created = await registerAdminTenant({
        display_name: tenantDisplayName.trim(),
        organization_domain: tenantDomain.trim() || null,
        security_settings: {
          enforce_pqc_transition_gates: true,
          require_dual_control_for_policy_changes: tenantDualControl,
          require_mfa_for_admin_ops: true,
          allowed_idp_domains: [],
        },
      });
      setTenant(created);
      setTenantNotRegistered(false);
      setStatusMsg(`Registered tenant '${created.tenant_id}'.`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(formatAdminError(err, "admin:tenant:write", "Failed to register tenant."));
    } finally {
      setBusy(false);
    }
  }

  async function handleUpdateTenantConfig(e: FormEvent) {
    e.preventDefault();
    if (!tenant) return;
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const updated = await updateMyTenant({
        display_name: tenantDisplayName.trim(),
        organization_domain: tenantDomain.trim() || null,
        quotas: { ...tenant.quotas, max_users: Number(tenantMaxUsers) || tenant.quotas.max_users },
        security_settings: {
          ...tenant.security_settings,
          require_dual_control_for_policy_changes: tenantDualControl,
        },
      });
      setTenant(updated);
      setStatusMsg("Updated tenant configuration and quotas.");
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(formatAdminError(err, "admin:tenant:write", "Failed to update tenant."));
    } finally {
      setBusy(false);
    }
  }

  async function handleTenantLifecycle(targetStatus: TenantStatus) {
    if (!tenantReason.trim()) {
      setErrorMsg("Enter a lifecycle rationale before changing tenant status.");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await transitionTenantLifecycle({
        target_status: targetStatus,
        reason: tenantReason.trim(),
      });
      setTenant(updated);
      setTenantReason("");
      setStatusMsg(`Tenant transitioned to '${updated.status}'.`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(
        formatAdminError(err, "admin:tenant:write", "Failed to transition tenant lifecycle."),
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleInviteUser(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const created = await inviteAdminUser({
        subject: inviteSubject.trim(),
        email: inviteEmail.trim(),
        display_name: inviteName.trim(),
        department: inviteDept.trim() || null,
        activate_immediately: inviteActivate,
      });
      setInviteSubject("");
      setInviteEmail("");
      setInviteName("");
      setInviteDept("");
      setStatusMsg(`Onboarded OIDC user '${created.subject}' (${created.status}).`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(formatAdminError(err, "admin:user:write", "Failed to onboard user."));
    } finally {
      setBusy(false);
    }
  }

  async function handleUserLifecycle(
    userId: string,
    targetStatus: "active" | "suspended" | "deactivated",
  ) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await transitionAdminUserLifecycle(userId, {
        target_status: targetStatus,
        reason: userActionReason.trim() || "Administrative lifecycle transition",
        revoke_active_sessions: targetStatus !== "active",
      });
      setStatusMsg(`User '${updated.subject}' transitioned to '${updated.status}'.`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(
        formatAdminError(err, "admin:user:write", "Failed to change user lifecycle status."),
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeSessions(userId: string) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await revokeAdminUserSessions(
        userId,
        userActionReason.trim() || "Forced administrative session revocation",
      );
      setStatusMsg(`Revoked active sessions for '${updated.subject}'.`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(formatAdminError(err, "admin:user:write", "Failed to revoke sessions."));
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateRole(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const created = await createAdminRole({
        role_name: newRoleName.trim(),
        description: newRoleDesc.trim(),
        permissions: selectedRolePerms,
        inherits_from_role_id: newRoleParentId || null,
        is_admin_role: newRoleIsAdmin,
      });
      setNewRoleName("");
      setNewRoleDesc("");
      setNewRoleParentId("");
      setNewRoleIsAdmin(false);
      setStatusMsg(`Created role '${created.role_name}'.`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(formatAdminError(err, "admin:role:write", "Failed to create role."));
    } finally {
      setBusy(false);
    }
  }

  async function handleAssignRole(e: FormEvent) {
    e.preventDefault();
    if (!assignTargetUserId || !assignRoleId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const assigned = await assignUserRole(assignTargetUserId, {
        role_id: assignRoleId,
        justification: userActionReason.trim() || "RBAC governance assignment",
      });
      setStatusMsg(`Assigned role '${assigned.role_name}'.`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(formatAdminError(err, "admin:role:write", "Failed to assign role."));
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeRole(userId: string, roleName: string) {
    const matchedRole = roles.find((r) => r.role_name === roleName);
    if (!matchedRole) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await revokeUserRole(
        userId,
        matchedRole.role_id,
        userActionReason.trim() || "RBAC governance revocation",
      );
      setStatusMsg(`Revoked role '${roleName}'.`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(formatAdminError(err, "admin:role:write", "Failed to revoke role."));
    } finally {
      setBusy(false);
    }
  }

  async function handleUpsertPolicy(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const activeExisting = policies.find(
        (p) => p.policy_name === policyName.trim() && p.is_active,
      );
      const saved = await upsertEnterprisePolicy({
        policy_name: policyName.trim(),
        expected_version: activeExisting ? activeExisting.version_number : 0,
        config: {
          minimum_protection_mode: policyMinMode,
          crypto_engine_policy_name: "nist-pqc-baseline",
          hndl_critical_threshold: Number(hndlCritical) || 80,
          hndl_high_threshold: Number(hndlHigh) || 60,
          migration_require_approval_for_execution: true,
          migration_block_silent_downgrade: true,
          vault_policy_requirement: vaultReq,
          vault_max_retention_days: 365,
          vault_max_file_bytes: 8 * 1024 * 1024,
          communications_policy_requirement: commReq,
          communications_max_epoch_ttl_seconds: 86400,
          auth_max_grant_ttl_seconds: 3600,
          require_mfa_for_sensitive_admin_ops: true,
        },
        change_summary: policySummaryText.trim(),
      });
      setStatusMsg(`Activated policy '${saved.policy_name}' v${saved.version_number}.`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(formatAdminError(err, "admin:policy:write", "Failed to save enterprise policy."));
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateApproval(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const activeExisting = policies.find(
        (p) => p.policy_name === approvalTargetId.trim() && p.is_active,
      );
      const proposed: Record<string, unknown> =
        approvalType === "policy_update"
          ? {
              change_summary: approvalRationale.trim(),
              config: {
                minimum_protection_mode: policyMinMode,
                crypto_engine_policy_name: "nist-pqc-baseline",
                hndl_critical_threshold: Number(hndlCritical) || 80,
                hndl_high_threshold: Number(hndlHigh) || 60,
                migration_require_approval_for_execution: true,
                migration_block_silent_downgrade: true,
                vault_policy_requirement: vaultReq,
                vault_max_retention_days: 365,
                vault_max_file_bytes: 8 * 1024 * 1024,
                communications_policy_requirement: commReq,
                communications_max_epoch_ttl_seconds: 86400,
                auth_max_grant_ttl_seconds: 3600,
                require_mfa_for_sensitive_admin_ops: true,
              },
            }
          : { reason: approvalRationale.trim() };

      const created = await createAdminApproval({
        request_type: approvalType,
        target_resource_type:
          approvalType === "policy_update" ? "enterprise_policy" : "tenant",
        target_resource_id: approvalTargetId.trim(),
        expected_policy_version:
          approvalType === "policy_update"
            ? activeExisting
              ? activeExisting.version_number
              : 0
            : null,
        proposed_changes: proposed,
        rationale: approvalRationale.trim(),
      });
      setApprovalRationale("");
      setStatusMsg(`Submitted dual-control approval request (${created.request_type}).`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(
        formatAdminError(err, "admin:approval:request", "Failed to create approval request."),
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleDecideApproval(
    approvalId: string,
    decision: "approved" | "rejected",
  ) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const decided = await decideAdminApproval(approvalId, {
        decision,
        decision_rationale: decisionRationale.trim(),
      });
      setStatusMsg(`Approval marked '${decided.status}'.`);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(
        formatAdminError(err, "admin:approval:decide", "Failed to record governance decision."),
      );
    } finally {
      setBusy(false);
    }
  }

  function toggleRolePerm(perm: string) {
    setSelectedRolePerms((prev) =>
      prev.includes(perm) ? prev.filter((p) => p !== perm) : [...prev, perm],
    );
  }

  return (
    <div data-testid="administration-section">
      <section className="panel-card">
        <div className="panel-header">
          <div>
            <h2>Enterprise Administration & Governance</h2>
            <p className="muted-note">
              Centralized tenant lifecycle, OIDC identity governance, least-privilege RBAC,
              enterprise PQC security baselines, and dual-control approvals.
            </p>
          </div>
          {principal ? (
            <div className="badge-row">
              <span className="pill pill-neutral">Subject: {principal.subject}</span>
              <span className="pill pill-ok">Tenant: {principal.tenant_id}</span>
              <span className="pill pill-neutral">
                Verified Permissions: {principal.permissions.length}
              </span>
            </div>
          ) : null}
        </div>

        <div className="subtab-bar" role="tablist" aria-label="Administration subsections">
          {(
            [
              ["tenant", "Tenant & Quotas"],
              ["users", `Users (${usersTotal})`],
              ["roles", `Roles & RBAC (${rolesTotal})`],
              ["policies", `Security Policies (${policies.length})`],
              ["approvals", `Approvals (${approvals.length})`],
              ["activity", `Activity (${activity.length})`],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={subTab === id}
              className={`btn-secondary ${subTab === id ? "nav-btn-active" : ""}`}
              onClick={() => setSubTab(id)}
            >
              {label}
            </button>
          ))}
        </div>

        {loading ? (
          <p className="muted-note" role="status">
            Loading Enterprise Administration telemetry...
          </p>
        ) : null}
        {errorMsg ? (
          <p className="error-banner" role="alert">
            {errorMsg}
          </p>
        ) : null}
        {statusMsg ? (
          <p className="status-banner" role="status">
            {statusMsg}
          </p>
        ) : null}
      </section>

      {subTab === "tenant" ? (
        <section className="panel-card">
          <h3>Tenant Lifecycle & Security Posture</h3>
          {tenantNotRegistered && hasPerm("admin:tenant:write") ? (
            <form onSubmit={(e) => void handleRegisterTenant(e)} className="admin-form">
              <p className="muted-note">
                This tenant is not yet registered in Enterprise Administration. Register it to
                enable quotas, RBAC governance, and cross-module enterprise policies.
              </p>
              <label>
                Organization Name
                <input
                  type="text"
                  required
                  value={tenantDisplayName}
                  onChange={(e) => setTenantDisplayName(e.target.value)}
                  placeholder="Acme Financial Corp"
                />
              </label>
              <label>
                Primary Domain
                <input
                  type="text"
                  value={tenantDomain}
                  onChange={(e) => setTenantDomain(e.target.value)}
                  placeholder="acme.example"
                />
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={tenantDualControl}
                  onChange={(e) => setTenantDualControl(e.target.checked)}
                />{" "}
                Require dual-control approval for active policy updates
              </label>
              <button type="submit" className="btn-primary" disabled={busy}>
                Register Tenant
              </button>
            </form>
          ) : tenant ? (
            <>
              <div className="stats-grid">
                <article className="stat-card">
                  <span className="stat-label">Tenant ID</span>
                  <strong className="mono">{tenant.tenant_id}</strong>
                </article>
                <article className="stat-card">
                  <span className="stat-label">Lifecycle Status</span>
                  <span className={`pill ${tenant.status === "active" ? "pill-ok" : "pill-high"}`}>
                    {tenant.status}
                  </span>
                </article>
                <article className="stat-card">
                  <span className="stat-label">User Quota</span>
                  <strong>
                    {usersTotal} / {tenant.quotas.max_users}
                  </strong>
                </article>
                <article className="stat-card">
                  <span className="stat-label">Dual-Control Policies</span>
                  <strong>
                    {tenant.security_settings.require_dual_control_for_policy_changes
                      ? "Enforced"
                      : "Optional"}
                  </strong>
                </article>
              </div>

              {hasPerm("admin:tenant:write") && tenant.status !== "archived" ? (
                <form onSubmit={(e) => void handleUpdateTenantConfig(e)} className="admin-form">
                  <label>
                    Display Name
                    <input
                      type="text"
                      value={tenantDisplayName}
                      onChange={(e) => setTenantDisplayName(e.target.value)}
                    />
                  </label>
                  <label>
                    Organization Domain
                    <input
                      type="text"
                      value={tenantDomain}
                      onChange={(e) => setTenantDomain(e.target.value)}
                    />
                  </label>
                  <label>
                    Max Users Quota
                    <input
                      type="number"
                      min={1}
                      max={100000}
                      value={tenantMaxUsers}
                      onChange={(e) => setTenantMaxUsers(e.target.value)}
                    />
                  </label>
                  <label>
                    <input
                      type="checkbox"
                      checked={tenantDualControl}
                      onChange={(e) => setTenantDualControl(e.target.checked)}
                    />{" "}
                    Require dual-control approval for active policy changes
                  </label>
                  <button type="submit" className="btn-primary" disabled={busy}>
                    Save Tenant Settings
                  </button>

                  <div className="lifecycle-bar">
                    <input
                      type="text"
                      value={tenantReason}
                      onChange={(e) => setTenantReason(e.target.value)}
                      placeholder="Mandatory lifecycle rationale..."
                    />
                    {tenant.status === "active" ? (
                      <button
                        type="button"
                        className="btn-secondary"
                        disabled={busy}
                        onClick={() => void handleTenantLifecycle("suspended")}
                      >
                        Suspend Tenant
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="btn-secondary"
                        disabled={busy}
                        onClick={() => void handleTenantLifecycle("active")}
                      >
                        Activate Tenant
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn-secondary"
                      disabled={busy}
                      onClick={() => void handleTenantLifecycle("archived")}
                    >
                      Archive Tenant
                    </button>
                  </div>
                </form>
              ) : null}
            </>
          ) : (
            <p className="muted-note">
              {hasPerm("admin:tenant:read")
                ? "Tenant record is not loaded."
                : "Missing permission admin:tenant:read."}
            </p>
          )}
        </section>
      ) : null}

      {subTab === "users" ? (
        <section className="panel-card">
          <h3>Enterprise User Directory & Session Governance</h3>
          {hasPerm("admin:user:write") ? (
            <form onSubmit={(e) => void handleInviteUser(e)} className="admin-form">
              <div className="form-grid">
                <input
                  type="text"
                  required
                  value={inviteSubject}
                  onChange={(e) => setInviteSubject(e.target.value)}
                  placeholder="OIDC Subject (sub)"
                />
                <input
                  type="email"
                  required
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder="user@enterprise.example"
                />
                <input
                  type="text"
                  required
                  value={inviteName}
                  onChange={(e) => setInviteName(e.target.value)}
                  placeholder="Display Name"
                />
                <input
                  type="text"
                  value={inviteDept}
                  onChange={(e) => setInviteDept(e.target.value)}
                  placeholder="Department (optional)"
                />
              </div>
              <label>
                <input
                  type="checkbox"
                  checked={inviteActivate}
                  onChange={(e) => setInviteActivate(e.target.checked)}
                />{" "}
                Activate immediately upon onboarding (OIDC verified)
              </label>
              <button type="submit" className="btn-primary" disabled={busy}>
                Invite / Onboard User
              </button>
            </form>
          ) : null}

          {hasPerm("admin:user:write") || hasPerm("admin:role:write") ? (
            <div className="inline-control">
              <label>
                Governance Action Rationale:
                <input
                  type="text"
                  value={userActionReason}
                  onChange={(e) => setUserActionReason(e.target.value)}
                />
              </label>
            </div>
          ) : null}

          {users.length === 0 ? (
            <p className="muted-note">No tenant users onboarded yet.</p>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Subject</th>
                  <th>Email</th>
                  <th>Status</th>
                  <th>Assigned Roles</th>
                  <th>Session Revoked Before</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.user_id}>
                    <td className="mono">{u.subject}</td>
                    <td>{u.email}</td>
                    <td>
                      <span className={`pill ${u.status === "active" ? "pill-ok" : "pill-high"}`}>
                        {u.status}
                      </span>
                    </td>
                    <td>
                      {u.roles.length === 0 ? (
                        <span className="muted-note">None</span>
                      ) : (
                        u.roles.map((r) => (
                          <span key={r} className="pill pill-neutral">
                            {r}{" "}
                            {hasPerm("admin:role:write") ? (
                              <button
                                type="button"
                                className="inline-x"
                                aria-label={`Revoke role ${r} from ${u.subject}`}
                                disabled={busy}
                                onClick={() => void handleRevokeRole(u.user_id, r)}
                              >
                                ×
                              </button>
                            ) : null}
                          </span>
                        ))
                      )}
                    </td>
                    <td className="mono">{u.tokens_revoked_before ?? "None"}</td>
                    <td>
                      {hasPerm("admin:user:write") && u.status !== "deactivated" ? (
                        <div className="action-row">
                          {u.status !== "active" ? (
                            <button
                              type="button"
                              className="btn-secondary"
                              disabled={busy}
                              onClick={() => void handleUserLifecycle(u.user_id, "active")}
                            >
                              Activate
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn-secondary"
                              disabled={busy}
                              onClick={() => void handleUserLifecycle(u.user_id, "suspended")}
                            >
                              Suspend
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={busy}
                            onClick={() => void handleRevokeSessions(u.user_id)}
                          >
                            Revoke Sessions
                          </button>
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={busy}
                            onClick={() => void handleUserLifecycle(u.user_id, "deactivated")}
                          >
                            Deactivate
                          </button>
                        </div>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {hasPerm("admin:role:write") && users.length > 0 && roles.length > 0 ? (
            <form onSubmit={(e) => void handleAssignRole(e)} className="admin-form">
              <h4>Assign Role to User</h4>
              <div className="form-grid">
                <select
                  value={assignTargetUserId}
                  onChange={(e) => setAssignTargetUserId(e.target.value)}
                  required
                >
                  <option value="">Select user...</option>
                  {users
                    .filter((u) => u.status !== "deactivated" && u.subject !== principal?.subject)
                    .map((u) => (
                      <option key={u.user_id} value={u.user_id}>
                        {u.subject} ({u.email})
                      </option>
                    ))}
                </select>
                <select
                  value={assignRoleId}
                  onChange={(e) => setAssignRoleId(e.target.value)}
                  required
                >
                  <option value="">Select role...</option>
                  {roles.map((r) => (
                    <option key={r.role_id} value={r.role_id}>
                      {r.role_name} {r.is_admin_role ? "(Admin)" : ""}
                    </option>
                  ))}
                </select>
                <button type="submit" className="btn-primary" disabled={busy}>
                  Assign Role
                </button>
              </div>
            </form>
          ) : null}
        </section>
      ) : null}

      {subTab === "roles" ? (
        <section className="panel-card">
          <h3>RBAC Roles & Permission Inheritance</h3>
          {hasPerm("admin:role:write") ? (
            <form onSubmit={(e) => void handleCreateRole(e)} className="admin-form">
              <div className="form-grid">
                <input
                  type="text"
                  required
                  value={newRoleName}
                  onChange={(e) => setNewRoleName(e.target.value)}
                  placeholder="Role Name (e.g. pqc-auditor)"
                />
                <input
                  type="text"
                  required
                  value={newRoleDesc}
                  onChange={(e) => setNewRoleDesc(e.target.value)}
                  placeholder="Least-privilege role description"
                />
                <select
                  value={newRoleParentId}
                  onChange={(e) => setNewRoleParentId(e.target.value)}
                >
                  <option value="">No parent role (standalone)</option>
                  {roles.map((r) => (
                    <option key={r.role_id} value={r.role_id}>
                      Inherits from: {r.role_name}
                    </option>
                  ))}
                </select>
              </div>
              <label>
                <input
                  type="checkbox"
                  checked={newRoleIsAdmin}
                  onChange={(e) => setNewRoleIsAdmin(e.target.checked)}
                />{" "}
                Mark as Administrative Tier Role
              </label>
              <div className="permission-grid">
                {(permissionCatalog.length > 0
                  ? permissionCatalog
                  : principal?.permissions ?? []
                )
                  .filter((perm) => perms.has(perm))
                  .map((perm) => (
                    <label key={perm} className="perm-chip">
                      <input
                        type="checkbox"
                        checked={selectedRolePerms.includes(perm)}
                        onChange={() => toggleRolePerm(perm)}
                      />
                      <span className="mono">{perm}</span>
                    </label>
                  ))}
              </div>
              <button type="submit" className="btn-primary" disabled={busy}>
                Create Tenant Role
              </button>
            </form>
          ) : null}

          {roles.length === 0 ? (
            <p className="muted-note">No RBAC roles defined for this tenant.</p>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Role</th>
                  <th>Tier</th>
                  <th>Description</th>
                  <th>Effective Permissions</th>
                </tr>
              </thead>
              <tbody>
                {roles.map((r) => (
                  <tr key={r.role_id}>
                    <td>
                      <strong>{r.role_name}</strong>
                    </td>
                    <td>
                      <span className={`pill ${r.is_admin_role ? "pill-high" : "pill-neutral"}`}>
                        {r.is_admin_role ? "Admin Tier" : "Standard"}
                      </span>
                    </td>
                    <td>{r.description}</td>
                    <td className="mono">{r.effective_permissions.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      ) : null}

      {subTab === "policies" ? (
        <section className="panel-card">
          <h3>Enterprise Cross-Module PQC Security Policies</h3>
          {hasPerm("admin:policy:write") ? (
            <form onSubmit={(e) => void handleUpsertPolicy(e)} className="admin-form">
              <div className="form-grid">
                <label>
                  Policy Name
                  <input
                    type="text"
                    required
                    value={policyName}
                    onChange={(e) => setPolicyName(e.target.value)}
                  />
                </label>
                <label>
                  Minimum Cryptographic Mode
                  <select
                    value={policyMinMode}
                    onChange={(e) => setPolicyMinMode(e.target.value as CryptographicMode)}
                  >
                    <option value="classical">classical</option>
                    <option value="hybrid">hybrid (X25519 + ML-KEM-768)</option>
                    <option value="post_quantum">post_quantum (Pure PQC)</option>
                  </select>
                </label>
                <label>
                  Vault Requirement
                  <select
                    value={vaultReq}
                    onChange={(e) => setVaultReq(e.target.value as VaultPolicyRequirement)}
                  >
                    <option value="classical_allowed">classical_allowed</option>
                    <option value="hybrid_required">hybrid_required</option>
                    <option value="pqc_required">pqc_required</option>
                  </select>
                </label>
                <label>
                  Communications Requirement
                  <select
                    value={commReq}
                    onChange={(e) => setCommReq(e.target.value as CommPolicyRequirement)}
                  >
                    <option value="classical_allowed">classical_allowed</option>
                    <option value="hybrid_required">hybrid_required</option>
                    <option value="pqc_required">pqc_required</option>
                  </select>
                </label>
                <label>
                  HNDL High Threshold
                  <input
                    type="number"
                    min={25}
                    max={95}
                    value={hndlHigh}
                    onChange={(e) => setHndlHigh(e.target.value)}
                  />
                </label>
                <label>
                  HNDL Critical Threshold
                  <input
                    type="number"
                    min={50}
                    max={100}
                    value={hndlCritical}
                    onChange={(e) => setHndlCritical(e.target.value)}
                  />
                </label>
              </div>
              <input
                type="text"
                required
                value={policySummaryText}
                onChange={(e) => setPolicySummaryText(e.target.value)}
                placeholder="Change summary"
              />
              <button type="submit" className="btn-primary" disabled={busy}>
                Publish Enterprise Policy Version
              </button>
            </form>
          ) : null}

          {policies.length === 0 ? (
            <p className="muted-note">No enterprise security policies published yet.</p>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Policy</th>
                  <th>Version</th>
                  <th>State</th>
                  <th>Minimum Mode</th>
                  <th>Vault / Comms</th>
                  <th>Change Summary</th>
                </tr>
              </thead>
              <tbody>
                {policies.map((p) => (
                  <tr key={p.policy_id}>
                    <td>{p.policy_name}</td>
                    <td>v{p.version_number}</td>
                    <td>
                      <span className={`pill ${p.is_active ? "pill-ok" : "pill-neutral"}`}>
                        {p.is_active ? "Active" : "Historical"}
                      </span>
                    </td>
                    <td className="mono">{p.config.minimum_protection_mode}</td>
                    <td className="mono">
                      {p.config.vault_policy_requirement} /{" "}
                      {p.config.communications_policy_requirement}
                    </td>
                    <td>{p.change_summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      ) : null}

      {subTab === "approvals" ? (
        <section className="panel-card">
          <h3>Dual-Control Governance Approval Queue</h3>
          {hasPerm("admin:approval:request") ? (
            <form onSubmit={(e) => void handleCreateApproval(e)} className="admin-form">
              <div className="form-grid">
                <select
                  value={approvalType}
                  onChange={(e) => setApprovalType(e.target.value as ApprovalRequestType)}
                >
                  <option value="policy_update">policy_update</option>
                  <option value="tenant_suspension">tenant_suspension</option>
                  <option value="tenant_archival">tenant_archival</option>
                </select>
                <input
                  type="text"
                  required
                  value={approvalTargetId}
                  onChange={(e) => setApprovalTargetId(e.target.value)}
                  placeholder="Target resource ID"
                />
                <input
                  type="text"
                  required
                  value={approvalRationale}
                  onChange={(e) => setApprovalRationale(e.target.value)}
                  placeholder="Mandatory governance rationale..."
                />
              </div>
              <button type="submit" className="btn-primary" disabled={busy}>
                Submit Approval Request
              </button>
            </form>
          ) : null}

          {hasPerm("admin:approval:decide") ? (
            <div className="inline-control">
              <label>
                Reviewer Decision Rationale:
                <input
                  type="text"
                  value={decisionRationale}
                  onChange={(e) => setDecisionRationale(e.target.value)}
                />
              </label>
            </div>
          ) : null}

          {approvals.length === 0 ? (
            <p className="muted-note">No governance approval requests recorded.</p>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Target</th>
                  <th>Requester</th>
                  <th>Status</th>
                  <th>Decision SHA-256</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {approvals.map((a) => {
                  const canDecideThis =
                    hasPerm("admin:approval:decide") &&
                    a.status === "pending" &&
                    principal?.subject !== a.requester_actor_id;
                  return (
                    <tr key={a.approval_id}>
                      <td>{a.request_type}</td>
                      <td className="mono">{a.target_resource_id}</td>
                      <td className="mono">{a.requester_actor_id}</td>
                      <td>
                        <span
                          className={`pill ${a.status === "approved" ? "pill-ok" : a.status === "pending" ? "pill-medium" : "pill-high"}`}
                        >
                          {a.status}
                        </span>
                      </td>
                      <td className="mono">
                        {a.decision_digest_sha256
                          ? `${a.decision_digest_sha256.slice(0, 16)}...`
                          : "Pending"}
                      </td>
                      <td>
                        {canDecideThis ? (
                          <div className="action-row">
                            <button
                              type="button"
                              className="btn-primary"
                              disabled={busy}
                              onClick={() => void handleDecideApproval(a.approval_id, "approved")}
                            >
                              Approve
                            </button>
                            <button
                              type="button"
                              className="btn-secondary"
                              disabled={busy}
                              onClick={() => void handleDecideApproval(a.approval_id, "rejected")}
                            >
                              Reject
                            </button>
                          </div>
                        ) : a.status === "pending" && principal?.subject === a.requester_actor_id ? (
                          <span className="muted-note">Awaiting second approver (SoD)</span>
                        ) : (
                          <span className="muted-note">
                            {a.approver_actor_id ?? "No action available"}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </section>
      ) : null}

      {subTab === "activity" ? (
        <section className="panel-card">
          <h3>Tamper-Evident Administrative Activity Log</h3>
          {activity.length === 0 ? (
            <p className="muted-note">No administrative activity events recorded.</p>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Outcome</th>
                  <th>Actor</th>
                  <th>Hash Chain Digest</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {activity.map((ev) => (
                  <tr key={ev.event_id}>
                    <td className="mono">{ev.action}</td>
                    <td className="mono">
                      {ev.resource_type}:{ev.resource_id}
                    </td>
                    <td>
                      <span className="pill pill-ok">{ev.outcome}</span>
                    </td>
                    <td className="mono">{ev.actor_id ?? "system"}</td>
                    <td className="mono">{ev.event_hash_sha256.slice(0, 16)}...</td>
                    <td>{ev.created_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      ) : null}
    </div>
  );
}
