import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { build } from "esbuild";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);

let tmpBundleDir;

async function compileTsModule(entryRelPath) {
  if (!tmpBundleDir) {
    tmpBundleDir = await mkdtemp(path.join(FRONTEND_ROOT, ".tmp-test-"));
  }
  const outfile = path.join(
    tmpBundleDir,
    `${path.basename(entryRelPath, path.extname(entryRelPath))}-${Date.now()}-${Math.random().toString(16).slice(2)}.cjs`,
  );
  await build({
    entryPoints: [path.join(FRONTEND_ROOT, entryRelPath)],
    bundle: true,
    format: "cjs",
    platform: "node",
    jsx: "automatic",
    external: ["react", "react-dom", "react/jsx-runtime"],
    outfile,
  });
  return require(outfile);
}

test.after(async () => {
  if (tmpBundleDir) {
    await rm(tmpBundleDir, { recursive: true, force: true });
  }
});

test("apiClient injects Bearer JWT header, parses errors, and verifies download SHA-256", async () => {
  const client = await compileTsModule("src/services/apiClient.ts");
  const originalFetch = globalThis.fetch;

  try {
    client.setAuthToken("jwt-test-token-value");
    assert.equal(client.getAuthToken(), "jwt-test-token-value");

    const seenHeaders = [];
    globalThis.fetch = async (url, init = {}) => {
      seenHeaders.push({ url, headers: init.headers });
      if (String(url).endsWith("/dashboard/summary")) {
        return new Response(
          JSON.stringify({
            tenant_id: "tenant-alpha",
            generated_at: "2026-12-17T00:00:00Z",
            data_status: "ok",
            module_availability: { discovery: "ok", risk_engine: "ok" },
            data_warnings: [],
            total_discovered_assets: 12,
            unique_targets_count: 2,
            active_snapshots_count: 2,
            classical_count: 8,
            pqc_count: 2,
            hybrid_count: 2,
            unknown_count: 0,
            quantum_vulnerable_count: 8,
            hndl_severity_distribution: { critical: 2, high: 4, medium: 2, low: 0, info: 0 },
            critical_high_findings_count: 6,
            migration_plans_by_status: { approved: 1 },
            migration_completion_percent: 40,
            open_blockers_count: 1,
            unresolved_dependencies_count: 0,
            provider_readiness_verified_count: 4,
            provider_readiness_unverified_count: 2,
            provider_capability_gaps_count: 1,
            assessment_coverage_percent: 100,
            evidence_completeness_percent: 91.7,
            stale_assessments_count: 0,
            stale_plans_count: 0,
            incomplete_evidence_assets_count: 1,
            metric_definitions: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (String(url).includes("/reports/rep-1/download")) {
        const pdfPayload = Buffer.from("%PDF-1.4\n%qshield\n");
        const sha = createHash("sha256").update(pdfPayload).digest("hex");
        return new Response(pdfPayload, {
          status: 200,
          headers: {
            "Content-Type": "application/pdf",
            "Content-Disposition": 'attachment; filename="qshield-report.pdf"',
            "X-Report-SHA256": sha,
          },
        });
      }
      return new Response(
        JSON.stringify({
          error: {
            code: "AUTHORIZATION_ERROR",
            message: "Missing reporting:report:write permission",
            request_id: "req-403",
          },
        }),
        { status: 403, headers: { "Content-Type": "application/json" } },
      );
    };

    const summary = await client.fetchDashboardSummary();
    assert.equal(summary.tenant_id, "tenant-alpha");
    assert.equal(seenHeaders[0].headers.Authorization, "Bearer jwt-test-token-value");

    const downloaded = await client.downloadExecutiveReport("rep-1");
    assert.equal(downloaded.filename, "qshield-report.pdf");
    assert.equal(downloaded.integrityMatchesClientDigest, true);

    await assert.rejects(
      () =>
        client.createExecutiveReport({
          title: "Denied",
          report_type: "executive_posture",
          report_format: "pdf",
        }),
      (err) =>
        err instanceof client.ApiClientError &&
        err.status === 403 &&
        err.code === "AUTHORIZATION_ERROR",
    );
  } finally {
    client.setAuthToken(null);
    globalThis.fetch = originalFetch;
  }
});

test("ReadyDashboardContent renders empty, partial, and real data states accurately", async () => {
  const { ReadyDashboardContent } = await compileTsModule("src/features/reporting/DashboardPage.tsx");

  const emptyHtml = renderToStaticMarkup(
    React.createElement(ReadyDashboardContent, {
      activeTab: "overview",
      summary: {
        tenant_id: "tenant-empty",
        generated_at: "2026-12-17T00:00:00Z",
        data_status: "empty",
        module_availability: {
          discovery: "empty",
          crypto_engine: "empty",
          risk_engine: "empty",
          migration_engine: "empty",
        },
        data_warnings: [],
        total_discovered_assets: 0,
        unique_targets_count: 0,
        active_snapshots_count: 0,
        classical_count: 0,
        pqc_count: 0,
        hybrid_count: 0,
        unknown_count: 0,
        quantum_vulnerable_count: 0,
        hndl_severity_distribution: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        critical_high_findings_count: 0,
        migration_plans_by_status: {},
        migration_completion_percent: null,
        open_blockers_count: 0,
        unresolved_dependencies_count: 0,
        provider_readiness_verified_count: 0,
        provider_readiness_unverified_count: 0,
        provider_capability_gaps_count: 0,
        assessment_coverage_percent: null,
        evidence_completeness_percent: null,
        stale_assessments_count: 0,
        stale_plans_count: 0,
        incomplete_evidence_assets_count: 0,
        metric_definitions: [],
      },
      assets: null,
      risk: null,
      migration: null,
      trends: null,
      reports: [],
      totalReports: 0,
      reportsLoading: false,
      onRefreshReports: async () => {},
    }),
  );
  assert.match(emptyHtml, /No Tenant Cryptographic Data Persisted Yet/);
  assert.match(emptyHtml, /Unavailable/);

  const partialHtml = renderToStaticMarkup(
    React.createElement(ReadyDashboardContent, {
      activeTab: "overview",
      summary: {
        tenant_id: "tenant-partial",
        generated_at: "2026-12-17T00:00:00Z",
        data_status: "partial",
        module_availability: {
          discovery: "ok",
          crypto_engine: "ok",
          risk_engine: "unavailable",
          migration_engine: "empty",
        },
        data_warnings: ["HNDL Risk Engine telemetry temporarily unavailable."],
        total_discovered_assets: 4,
        unique_targets_count: 1,
        active_snapshots_count: 1,
        classical_count: 3,
        pqc_count: 1,
        hybrid_count: 0,
        unknown_count: 0,
        quantum_vulnerable_count: 3,
        hndl_severity_distribution: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        critical_high_findings_count: 0,
        migration_plans_by_status: {},
        migration_completion_percent: null,
        open_blockers_count: 0,
        unresolved_dependencies_count: 0,
        provider_readiness_verified_count: 0,
        provider_readiness_unverified_count: 0,
        provider_capability_gaps_count: 0,
        assessment_coverage_percent: 0,
        evidence_completeness_percent: 100,
        stale_assessments_count: 0,
        stale_plans_count: 0,
        incomplete_evidence_assets_count: 0,
        metric_definitions: [],
      },
      assets: {
        tenant_id: "tenant-partial",
        generated_at: "2026-12-17T00:00:00Z",
        data_status: "partial",
        data_warnings: [],
        total_unique_assets: 4,
        by_cryptographic_mode: { classical: 3, post_quantum: 1 },
        by_readiness: { quantum_vulnerable: 3, quantum_safe: 1 },
        by_asset_type: { algorithm: 4 },
        by_source_type: { tls_config: 4 },
        top_algorithms: [
          {
            normalized_algorithm: "X25519",
            cryptographic_mode: "classical",
            readiness: "quantum_vulnerable",
            count: 3,
          },
        ],
        high_priority_assets: [],
        total_high_priority_assets: 0,
        limit: 50,
        offset: 0,
      },
      risk: null,
      migration: null,
      trends: {
        tenant_id: "tenant-partial",
        generated_at: "2026-12-17T00:00:00Z",
        data_status: "partial",
        data_warnings: [],
        start_date: "2026-09-18T00:00:00Z",
        end_date: "2026-12-17T00:00:00Z",
        points: [],
        total_points: 0,
        limit: 50,
        offset: 0,
      },
      reports: [],
      totalReports: 0,
      reportsLoading: false,
      onRefreshReports: async () => {},
    }),
  );
  assert.match(partialHtml, /Telemetry Status: PARTIAL/);
  assert.match(partialHtml, /risk_engine=unavailable/);
  assert.match(partialHtml, /X25519/);
  assert.match(partialHtml, /role="img"/);
});

test("Vault API client verifies decrypted download SHA-256 and VaultSection renders cleanly", async () => {
  const client = await compileTsModule("src/services/apiClient.ts");
  const { VaultSection, evaluateDownloadIntegrity, executeVaultDownload } = await compileTsModule(
    "src/features/vault/VaultSection.tsx",
  );
  const originalFetch = globalThis.fetch;

  try {
    client.setAuthToken("vault-jwt-token");
    const plaintext = Buffer.from("vault-decrypted-content-123");
    const sha = createHash("sha256").update(plaintext).digest("hex");

    // 1. M2 true outcome: matching SHA-256 saves blob and reports verified
    globalThis.fetch = async (url) => {
      if (String(url).includes("/vault/files/f-1/download")) {
        return new Response(plaintext, {
          status: 200,
          headers: {
            "Content-Type": "text/plain",
            "Content-Disposition": 'attachment; filename="secret.txt"',
            "X-Vault-Plaintext-SHA256": sha,
            "X-Vault-Protection-Mode": "classical",
          },
        });
      }
      if (String(url).includes("/vault/files/f-corrupt/download")) {
        // M2 false outcome: tampered body against original SHA-256 header
        return new Response(Buffer.from("corrupted-content-999"), {
          status: 200,
          headers: {
            "Content-Type": "text/plain",
            "Content-Disposition": 'attachment; filename="tampered.txt"',
            "X-Vault-Plaintext-SHA256": sha,
            "X-Vault-Protection-Mode": "classical",
          },
        });
      }
      if (String(url).includes("/vault/files/f-no-hdr/download")) {
        // M2 null outcome: missing SHA-256 header (or unavailable crypto.subtle)
        return new Response(plaintext, {
          status: 200,
          headers: {
            "Content-Type": "text/plain",
            "Content-Disposition": 'attachment; filename="nodigest.txt"',
            "X-Vault-Protection-Mode": "classical",
          },
        });
      }
      return new Response(
        JSON.stringify({
          cryptography_version: "51.0.1",
          openssl_version: "OpenSSL 3.0.18",
          aes_256_gcm_supported: true,
          hkdf_sha256_supported: true,
          aes_kwp_supported: true,
          x25519_supported: true,
          ml_kem_768_supported: false,
          hybrid_x25519_mlkem768_supported: false,
          pqc_kem_provider_name: null,
          pqc_kem_provider_version: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const caps = await client.fetchVaultCapabilities();
    assert.equal(caps.ml_kem_768_supported, false);

    const savedFiles = [];
    const okOutcome = await executeVaultDownload(
      "f-1",
      (_blob, name) => savedFiles.push(name),
      client.downloadVaultFile,
    );
    assert.equal(okOutcome.allowSave, true);
    assert.equal(okOutcome.level, "verified");
    assert.deepEqual(savedFiles, ["secret.txt"]);

    // 2. M2 false outcome: digest mismatch aborts browser save completely!
    const mismatchOutcome = await executeVaultDownload(
      "f-corrupt",
      (_blob, name) => savedFiles.push(name),
      client.downloadVaultFile,
    );
    assert.equal(mismatchOutcome.allowSave, false);
    assert.equal(mismatchOutcome.level, "error");
    assert.match(mismatchOutcome.message, /aborted download/i);
    assert.deepEqual(savedFiles, ["secret.txt"]);

    // 3. M2 null outcome: unavailable client digest warns explicitly
    const nullOutcome = await executeVaultDownload(
      "f-no-hdr",
      (_blob, name) => savedFiles.push(name),
      client.downloadVaultFile,
    );
    assert.equal(nullOutcome.allowSave, true);
    assert.equal(nullOutcome.level, "warn");
    assert.match(nullOutcome.message, /unavailable/i);
    assert.deepEqual(savedFiles, ["secret.txt", "nodigest.txt"]);

    assert.equal(evaluateDownloadIntegrity("x.txt", false).allowSave, false);

    // 4. L2: API error banners & pagination rendering
    const vaultHtml = renderToStaticMarkup(
      React.createElement(VaultSection, {
        initialState: {
          loading: false,
          keysError: "Access denied (vault:key:read): Insufficient permissions.",
          filesError: "HTTP_500: Encrypted inventory query timed out.",
        },
      }),
    );
    assert.match(vaultHtml, /Access denied \(vault:key:read\)/);
    assert.match(vaultHtml, /HTTP_500: Encrypted inventory query timed out/);
    assert.doesNotMatch(vaultHtml, /No KEK references provisioned/);
    assert.doesNotMatch(vaultHtml, /No encrypted files stored/);

    const paginatedHtml = renderToStaticMarkup(
      React.createElement(VaultSection, {
        initialState: {
          loading: false,
          keys: [
            {
              key_id: "k-1",
              tenant_id: "t-1",
              key_alias: "kek-page",
              key_version: 1,
              is_active: true,
              status: "active",
              backend_type: "env_master_key",
              protection_mode: "classical",
              wrap_algorithm: "AES-256-GCM-WRAP",
              kem_algorithm: null,
              provider_name: "cryptography.env_hkdf",
              provider_version: "51.0.1",
              external_key_uri: null,
              public_key_fingerprint_sha256: null,
              dependent_version_count: 2,
              created_by_actor_id: "u1",
              created_at: "2026-12-17T00:00:00Z",
              retired_at: null,
            },
          ],
          keysTotal: 55,
          keysOffset: 20,
          files: [
            {
              file_id: "f-21",
              tenant_id: "t-1",
              filename: "page-doc.txt",
              content_type: "text/plain",
              status: "active",
              current_version_number: 1,
              retention_expires_at: null,
              created_by_actor_id: "u1",
              created_at: "2026-12-17T00:00:00Z",
              updated_at: "2026-12-17T00:00:00Z",
              deleted_at: null,
              active_version: null,
            },
          ],
          filesTotal: 42,
          filesOffset: 20,
        },
      }),
    );
    assert.match(paginatedHtml, /Showing 21–21 of 55/);
    assert.match(paginatedHtml, /Showing 21–21 of 42/);
    assert.match(paginatedHtml, /Previous Keys/);
    assert.match(paginatedHtml, /Next Files/);
  } finally {
    client.setAuthToken(null);
    globalThis.fetch = originalFetch;
  }
});

test("Communications API client & CommunicationsSection render loading, error, revoked, and ready states", async () => {
  const client = await compileTsModule("src/services/apiClient.ts");
  const { CommunicationsSection } = await compileTsModule(
    "src/features/communications/CommunicationsSection.tsx",
  );
  const originalFetch = globalThis.fetch;

  try {
    client.setAuthToken("comm-jwt-token");
    globalThis.fetch = async (url, init = {}) => {
      if (String(url).includes("/communications/capabilities")) {
        return new Response(
          JSON.stringify({
            cryptography_version: "51.0.1",
            openssl_version: "OpenSSL 3.0.18",
            aes_256_gcm_supported: true,
            hkdf_sha256_supported: true,
            x25519_supported: true,
            ml_kem_768_supported: false,
            hybrid_x25519_mlkem768_supported: false,
            pqc_kem_provider_name: null,
            pqc_kem_provider_version: null,
            security_model: "server_mediated_session_aead",
            end_to_end_client_keys_managed: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (String(url).endsWith("/communications/conversations") && init.method === "POST") {
        return new Response(
          JSON.stringify({
            conversation_id: "c-1",
            tenant_id: "t-1",
            title: "SOC Bridge",
            status: "active",
            policy_requirement: "classical_allowed",
            retention_days: null,
            retention_expires_at: null,
            archived_at: null,
            participant_count: 1,
            active_session: null,
            created_by_actor_id: "alice",
            created_at: "2026-12-17T00:00:00Z",
            updated_at: "2026-12-17T00:00:00Z",
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ items: [], total: 0, limit: 20, offset: 0 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const caps = await client.fetchCommCapabilities();
    assert.equal(caps.ml_kem_768_supported, false);
    assert.equal(caps.end_to_end_client_keys_managed, false);
    const created = await client.createConversation({ title: "SOC Bridge" });
    assert.equal(created.conversation_id, "c-1");

    const errorHtml = renderToStaticMarkup(
      React.createElement(CommunicationsSection, {
        initialState: {
          loading: false,
          errorMsg: "Permission / membership denied (comm:conversation:read): Insufficient permissions.",
        },
      }),
    );
    assert.match(errorHtml, /Permission \/ membership denied/);
    assert.doesNotMatch(errorHtml, /No conversations found for your authenticated identity/);

    const emptyHtml = renderToStaticMarkup(
      React.createElement(CommunicationsSection, {
        initialState: { loading: false, conversations: [], conversationsTotal: 0 },
      }),
    );
    assert.match(emptyHtml, /No conversations found for your authenticated identity/);

    const readyHtml = renderToStaticMarkup(
      React.createElement(CommunicationsSection, {
        initialState: {
          loading: false,
          capabilities: caps,
          conversations: [created],
          conversationsTotal: 1,
          selectedConversation: created,
          messages: [
            {
              message_id: "m-1",
              conversation_id: "c-1",
              tenant_id: "t-1",
              session_id: "s-1",
              key_epoch: 1,
              sequence_number: 1,
              sender_actor_id: "alice",
              content_type: "text/plain",
              body: null,
              decryption_status: "revoked_session",
              protection_mode: "classical",
              quantum_readiness: "quantum_vulnerable",
              key_exchange_algorithm: "X25519",
              aead_algorithm: "AES-256-GCM",
              ciphertext_sha256: "a".repeat(64),
              plaintext_sha256: "b".repeat(64),
              delivery_status: "sent",
              acknowledged_acks: {},
              acknowledged_by_actor_id: null,
              acknowledged_at: null,
              client_message_id: null,
              request_id: "req-1",
              created_at: "2026-12-17T00:00:00Z",
            },
          ],
          messagesTotal: 1,
        },
      }),
    );
    assert.match(readyHtml, /server_mediated_session_aead/);
    assert.match(readyHtml, /Session Key Revoked — Decryption Blocked/);
    assert.match(readyHtml, /SOC Bridge/);
  } finally {
    client.setAuthToken(null);
    globalThis.fetch = originalFetch;
  }
});

test("Administration API client & AdministrationSection enforce permission gating and governance states", async () => {
  const client = await compileTsModule("src/services/apiClient.ts");
  const { AdministrationSection } = await compileTsModule(
    "src/features/administration/AdministrationSection.tsx",
  );
  const originalFetch = globalThis.fetch;

  try {
    client.setAuthToken("admin-jwt-token");
    globalThis.fetch = async (url, init = {}) => {
      if (String(url).endsWith("/admin/me")) {
        return new Response(
          JSON.stringify({
            subject: "sec-approver",
            tenant_id: "t-admin",
            roles: ["tenant-admin"],
            permissions: ["admin:tenant:read", "admin:approval:read", "admin:approval:decide"],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (String(url).includes("/decide") && init.method === "POST") {
        return new Response(
          JSON.stringify({
            approval_id: "apr-1",
            tenant_id: "t-admin",
            request_type: "policy_update",
            target_resource_type: "enterprise_policy",
            target_resource_id: "enterprise-security-baseline",
            expected_policy_version: 1,
            proposed_changes: {},
            rationale: "Upgrade to hybrid",
            status: "approved",
            requester_actor_id: "sec-requester",
            approver_actor_id: "sec-approver",
            decision_rationale: "Verified",
            decision_digest_sha256: "f".repeat(64),
            decided_at: "2026-12-17T00:00:00Z",
            executed_at: "2026-12-17T00:00:00Z",
            request_id: "req-dec-1",
            created_at: "2026-12-17T00:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    };

    const me = await client.fetchAdminPrincipal();
    assert.equal(me.tenant_id, "t-admin");
    const decided = await client.decideAdminApproval("apr-1", {
      decision: "approved",
      decision_rationale: "Verified",
    });
    assert.equal(decided.status, "approved");

    // Verify UI gates Approve/Reject buttons based on SoD (requester != current principal)
    const approvalItem = {
      approval_id: "apr-pending",
      tenant_id: "t-admin",
      request_type: "policy_update",
      target_resource_type: "enterprise_policy",
      target_resource_id: "enterprise-security-baseline",
      expected_policy_version: 1,
      proposed_changes: {},
      rationale: "Upgrade baseline",
      status: "pending",
      requester_actor_id: "sec-requester",
      approver_actor_id: null,
      decision_rationale: null,
      decision_digest_sha256: null,
      decided_at: null,
      executed_at: null,
      request_id: "req-p-1",
      created_at: "2026-12-17T00:00:00Z",
    };

    const approverHtml = renderToStaticMarkup(
      React.createElement(AdministrationSection, {
        initialState: {
          activeSubTab: "approvals",
          principal: me,
          approvals: [approvalItem],
        },
      }),
    );
    assert.match(approverHtml, /Approve/);
    assert.match(approverHtml, /Reject/);

    // Requester viewing their own pending request sees SoD message instead of Approve/Reject
    const selfRequesterHtml = renderToStaticMarkup(
      React.createElement(AdministrationSection, {
        initialState: {
          activeSubTab: "approvals",
          principal: { ...me, subject: "sec-requester" },
          approvals: [approvalItem],
        },
      }),
    );
    assert.match(selfRequesterHtml, /Awaiting second approver \(SoD\)/);
    assert.doesNotMatch(selfRequesterHtml, />Approve</);
  } finally {
    client.setAuthToken(null);
    globalThis.fetch = originalFetch;
  }
});

test("Unified ReadyDashboardContent renders Vault, Communications, and Governance overview cards", async () => {
  const { ReadyDashboardContent } = await compileTsModule(
    "src/features/reporting/DashboardPage.tsx",
  );
  const summaryWithAll = {
    tenant_id: "tenant-unified",
    generated_at: "2026-12-17T00:00:00Z",
    data_status: "ok",
    module_availability: {
      discovery: "ok",
      crypto_engine: "ok",
      risk_engine: "ok",
      migration_engine: "ok",
      vault: "ok",
      communications: "ok",
      administration: "ok",
    },
    data_warnings: [],
    total_discovered_assets: 4,
    unique_targets_count: 1,
    active_snapshots_count: 1,
    classical_count: 2,
    pqc_count: 1,
    hybrid_count: 1,
    unknown_count: 0,
    quantum_vulnerable_count: 2,
    hndl_severity_distribution: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
    critical_high_findings_count: 2,
    migration_plans_by_status: { draft: 1, in_review: 0, approved: 0, executing: 0, completed: 0, reassessment_required: 0, archived: 0, superseded: 0 },
    migration_completion_percent: 25,
    open_blockers_count: 1,
    unresolved_dependencies_count: 0,
    provider_readiness_verified_count: 1,
    provider_readiness_unverified_count: 0,
    provider_capability_gaps_count: 0,
    assessment_coverage_percent: 100,
    evidence_completeness_percent: 100,
    stale_assessments_count: 0,
    stale_plans_count: 0,
    incomplete_evidence_assets_count: 0,
    vault_summary: {
      total_keys: 2,
      active_keys: 1,
      deprecated_keys: 1,
      retired_keys: 0,
      deprecated_keys_with_dependents: 1,
      active_files: 3,
      total_ciphertext_bytes: 2048,
      files_by_mode: { hybrid: 2, classical: 1 },
      pqc_or_hybrid_files_count: 2,
      classical_files_count: 1,
    },
    communications_summary: {
      total_conversations: 2,
      active_conversations: 2,
      archived_conversations: 0,
      active_sessions: 2,
      revoked_sessions: 1,
      total_messages: 9,
      sessions_by_mode: { hybrid: 2 },
      ml_kem_768_supported: false,
      hybrid_x25519_mlkem768_supported: false,
      security_model: "server_mediated_session_aead",
    },
    governance_summary: {
      tenant_registered: true,
      tenant_status: "active",
      active_users: 5,
      invited_users: 1,
      suspended_users: 0,
      total_roles: 3,
      active_enterprise_policy_name: "enterprise-security-baseline",
      active_enterprise_policy_version: 2,
      minimum_protection_mode: "hybrid",
      pending_approvals_count: 1,
      approved_requests_count: 3,
      activity_events_count: 14,
    },
    metric_definitions: [],
  };

  const html = renderToStaticMarkup(
    React.createElement(ReadyDashboardContent, {
      activeTab: "overview",
      summary: summaryWithAll,
      assets: null,
      risk: null,
      migration: null,
      trends: null,
      reports: [],
      totalReports: 0,
      reportsLoading: false,
      onRefreshReports: async () => {},
      onNavigateTab: () => {},
    }),
  );
  assert.match(html, /3 Files/);
  assert.match(html, /PQC\/Hybrid Files: 2/);
  assert.match(html, /2 Sessions/);
  assert.match(html, /Pending Approvals: 1/);
  assert.match(html, /Open Vault/);
  assert.match(html, /Open Communications/);
  assert.match(html, /Open Governance/);
});
