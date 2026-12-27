import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  ApiClientError,
  cleanupExpiredVaultFiles,
  createVaultKey,
  deleteVaultFile,
  downloadVaultFile,
  fetchVaultCapabilities,
  listVaultFileVersions,
  listVaultFiles,
  listVaultKeys,
  retireVaultKey,
  rewrapVaultFile,
  rotateVaultKey,
  uploadVaultFile,
  verifyVaultFile,
} from "../../services/apiClient";
import type {
  KeyBackendType,
  VaultCryptoCapabilities,
  VaultFileSummary,
  VaultFileVersionSummary,
  VaultIntegrityVerificationResult,
  VaultKeyReferenceSummary,
  VaultPolicyRequirement,
} from "../../types/api";

export const VAULT_PAGE_LIMIT = 20;

export interface DownloadIntegrityOutcome {
  allowSave: boolean;
  level: "verified" | "warn" | "error";
  message: string;
}

export function evaluateDownloadIntegrity(
  filename: string,
  integrityMatchesClientDigest: boolean | null,
): DownloadIntegrityOutcome {
  if (integrityMatchesClientDigest === false) {
    return {
      allowSave: false,
      level: "error",
      message: `Integrity verification failed: aborted download of '${filename}' because client-side SHA-256 did not match server X-Vault-Plaintext-SHA256.`,
    };
  }
  if (integrityMatchesClientDigest === null) {
    return {
      allowSave: true,
      level: "warn",
      message: `Downloaded '${filename}' with server AEAD authentication, but client-side SHA-256 verification was unavailable in this browser context.`,
    };
  }
  return {
    allowSave: true,
    level: "verified",
    message: `Decrypted '${filename}'. Plaintext SHA-256 verified.`,
  };
}

export async function executeVaultDownload(
  fileId: string,
  triggerBrowserSave: (blob: Blob, filename: string) => void,
  fetcher: typeof downloadVaultFile = downloadVaultFile,
): Promise<DownloadIntegrityOutcome> {
  const artifact = await fetcher(fileId);
  const outcome = evaluateDownloadIntegrity(
    artifact.filename,
    artifact.integrityMatchesClientDigest,
  );
  if (!outcome.allowSave) {
    return outcome;
  }
  triggerBrowserSave(artifact.blob, artifact.filename);
  return outcome;
}

export interface VaultInitialViewState {
  capabilities?: VaultCryptoCapabilities | null;
  keys?: VaultKeyReferenceSummary[];
  keysTotal?: number;
  keysOffset?: number;
  keysError?: string | null;
  files?: VaultFileSummary[];
  filesTotal?: number;
  filesOffset?: number;
  filesError?: string | null;
  loading?: boolean;
  errorMsg?: string | null;
  warningMsg?: string | null;
  statusMsg?: string | null;
}

function formatApiFailure(err: unknown, permissionHint: string, fallback: string): string {
  if (err instanceof ApiClientError) {
    if (err.status === 401) {
      return `Authentication / session expired: ${err.message}`;
    }
    if (err.status === 403) {
      return `Access denied (${permissionHint}): ${err.message}`;
    }
    return `${err.code}: ${err.message}`;
  }
  return fallback;
}

export function VaultSection({
  initialState,
  refreshNonce = 0,
}: {
  initialState?: VaultInitialViewState;
  refreshNonce?: number;
} = {}) {
  const [capabilities, setCapabilities] = useState<VaultCryptoCapabilities | null>(
    initialState?.capabilities ?? null,
  );
  const [keys, setKeys] = useState<VaultKeyReferenceSummary[]>(initialState?.keys ?? []);
  const [keysTotal, setKeysTotal] = useState<number>(initialState?.keysTotal ?? 0);
  const [keysOffset, setKeysOffset] = useState<number>(initialState?.keysOffset ?? 0);
  const [keysError, setKeysError] = useState<string | null>(initialState?.keysError ?? null);

  const [files, setFiles] = useState<VaultFileSummary[]>(initialState?.files ?? []);
  const [filesTotal, setFilesTotal] = useState<number>(initialState?.filesTotal ?? 0);
  const [filesOffset, setFilesOffset] = useState<number>(initialState?.filesOffset ?? 0);
  const [filesError, setFilesError] = useState<string | null>(initialState?.filesError ?? null);

  const [loading, setLoading] = useState<boolean>(initialState?.loading ?? true);
  const [errorMsg, setErrorMsg] = useState<string | null>(initialState?.errorMsg ?? null);
  const [warningMsg, setWarningMsg] = useState<string | null>(initialState?.warningMsg ?? null);
  const [statusMsg, setStatusMsg] = useState<string | null>(initialState?.statusMsg ?? null);

  // Key creation state
  const [keyAlias, setKeyAlias] = useState<string>("default-vault-kek");
  const [backendType, setBackendType] = useState<KeyBackendType>("env_master_key");
  const [keyMode, setKeyMode] = useState<"classical" | "hybrid" | "post_quantum">("classical");
  const [keyBusy, setKeyBusy] = useState<boolean>(false);

  // Upload state
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadKeyAlias, setUploadKeyAlias] = useState<string>("default-vault-kek");
  const [policyReq, setPolicyReq] = useState<VaultPolicyRequirement>("classical_allowed");
  const [retentionDays, setRetentionDays] = useState<string>("");
  const [uploadProgress, setUploadProgress] = useState<number | null>(null);
  const [uploadBusy, setUploadBusy] = useState<boolean>(false);

  // Inspection / Version / Verification drawer state
  const [selectedVersionsFile, setSelectedVersionsFile] = useState<VaultFileSummary | null>(null);
  const [versions, setVersions] = useState<VaultFileVersionSummary[]>([]);
  const [verifyResult, setVerifyResult] = useState<VaultIntegrityVerificationResult | null>(null);

  const loadVaultState = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    setKeysError(null);
    setFilesError(null);

    const [capsRes, keysRes, filesRes] = await Promise.allSettled([
      fetchVaultCapabilities(),
      listVaultKeys(VAULT_PAGE_LIMIT, keysOffset),
      listVaultFiles(VAULT_PAGE_LIMIT, filesOffset),
    ]);

    if (capsRes.status === "fulfilled") {
      setCapabilities(capsRes.value);
    } else {
      setErrorMsg(
        formatApiFailure(
          capsRes.reason,
          "vault:file:read",
          "Unable to load Vault cryptographic capabilities.",
        ),
      );
    }

    if (keysRes.status === "fulfilled") {
      setKeys(keysRes.value.items);
      setKeysTotal(keysRes.value.total);
      const firstActive = keysRes.value.items.find((k) => k.is_active);
      if (firstActive) {
        setUploadKeyAlias(firstActive.key_alias);
      }
    } else {
      setKeys([]);
      setKeysTotal(0);
      setKeysError(
        formatApiFailure(keysRes.reason, "vault:key:read", "Unable to load tenant KEK references."),
      );
    }

    if (filesRes.status === "fulfilled") {
      setFiles(filesRes.value.items);
      setFilesTotal(filesRes.value.total);
    } else {
      setFiles([]);
      setFilesTotal(0);
      setFilesError(
        formatApiFailure(filesRes.reason, "vault:file:read", "Unable to load encrypted Vault files."),
      );
    }

    setLoading(false);
  }, [keysOffset, filesOffset]);

  useEffect(() => {
    if (initialState !== undefined) return;
    void loadVaultState();
  }, [initialState, loadVaultState, refreshNonce]);

  async function handleCreateKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setKeyBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const created = await createVaultKey({
        key_alias: keyAlias.trim(),
        backend_type: backendType,
        protection_mode: keyMode,
        kem_algorithm:
          keyMode === "hybrid"
            ? "X25519MLKEM768"
            : keyMode === "post_quantum"
              ? "ML-KEM-768"
              : null,
      });
      setStatusMsg(
        `Provisioned KEK '${created.key_alias}' v${created.key_version} (${created.protection_mode}).`,
      );
      setUploadKeyAlias(created.key_alias);
      await loadVaultState();
    } catch (err: unknown) {
      setErrorMsg(err instanceof ApiClientError ? `${err.code}: ${err.message}` : "Key create failed.");
    } finally {
      setKeyBusy(false);
    }
  }

  async function handleRotateKey(alias: string, rewrapExisting: boolean) {
    setKeyBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const res = await rotateVaultKey(alias, { rewrap_existing_versions: rewrapExisting });
      setStatusMsg(
        `Rotated '${res.key_alias}' v${res.from_version} -> v${res.to_version} (${res.rewrapped_versions_count} version(s) rewrapped).`,
      );
      await loadVaultState();
    } catch (err: unknown) {
      setErrorMsg(err instanceof ApiClientError ? `${err.code}: ${err.message}` : "Key rotation failed.");
    } finally {
      setKeyBusy(false);
    }
  }

  async function handleRetireKey(keyId: string) {
    setKeyBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const retired = await retireVaultKey(keyId);
      setStatusMsg(`Retired KEK '${retired.key_alias}' v${retired.key_version}.`);
      await loadVaultState();
    } catch (err: unknown) {
      setErrorMsg(err instanceof ApiClientError ? `${err.code}: ${err.message}` : "Key retire failed.");
    } finally {
      setKeyBusy(false);
    }
  }

  async function handleUpload(event: FormEvent<HTMLFormElement>, targetFileId?: string) {
    event.preventDefault();
    if (!selectedFile) {
      setErrorMsg("Select a file to encrypt and upload.");
      return;
    }
    setUploadBusy(true);
    setUploadProgress(0);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const retParsed = retentionDays.trim() ? Number(retentionDays.trim()) : null;
      const uploaded = await uploadVaultFile(
        selectedFile,
        {
          filename: selectedFile.name,
          contentType: selectedFile.type || "application/octet-stream",
          keyAlias: uploadKeyAlias,
          policyRequirement: policyReq,
          retentionDays: retParsed,
          fileId: targetFileId ?? null,
        },
        (pct) => setUploadProgress(pct),
      );
      setStatusMsg(
        `Encrypted '${uploaded.filename}' v${uploaded.current_version_number} (${uploaded.active_version?.protection_mode ?? "unknown"} / ${uploaded.active_version?.quantum_readiness ?? "unknown"}).`,
      );
      setSelectedFile(null);
      await loadVaultState();
    } catch (err: unknown) {
      setErrorMsg(err instanceof ApiClientError ? `${err.code}: ${err.message}` : "Upload failed.");
    } finally {
      setUploadBusy(false);
      setUploadProgress(null);
    }
  }

  async function handleVerify(file: VaultFileSummary) {
    setErrorMsg(null);
    try {
      const res = await verifyVaultFile(file.file_id);
      setVerifyResult(res);
      setStatusMsg(`Integrity verification for '${file.filename}': ${res.status.toUpperCase()}.`);
    } catch (err: unknown) {
      setErrorMsg(err instanceof ApiClientError ? `${err.code}: ${err.message}` : "Verify failed.");
    }
  }

  async function handleDownload(file: VaultFileSummary) {
    setErrorMsg(null);
    setWarningMsg(null);
    setStatusMsg(null);
    try {
      const outcome = await executeVaultDownload(file.file_id, (blob, filename) => {
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = filename;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        URL.revokeObjectURL(url);
      });
      if (!outcome.allowSave) {
        setErrorMsg(outcome.message);
        return;
      }
      if (outcome.level === "warn") {
        setWarningMsg(outcome.message);
      } else {
        setStatusMsg(outcome.message);
      }
    } catch (err: unknown) {
      setErrorMsg(err instanceof ApiClientError ? `${err.code}: ${err.message}` : "Download failed.");
    }
  }

  async function handleRewrap(file: VaultFileSummary) {
    setErrorMsg(null);
    try {
      const res = await rewrapVaultFile(file.file_id);
      setStatusMsg(
        `Rewrapped '${file.filename}' v${file.current_version_number} onto KEK v${res.new_key_version}.`,
      );
      await loadVaultState();
    } catch (err: unknown) {
      setErrorMsg(err instanceof ApiClientError ? `${err.code}: ${err.message}` : "Rewrap failed.");
    }
  }

  async function handleDelete(file: VaultFileSummary) {
    setErrorMsg(null);
    try {
      await deleteVaultFile(file.file_id);
      setStatusMsg(`Deleted '${file.filename}' and purged encrypted ciphertext blobs.`);
      if (selectedVersionsFile?.file_id === file.file_id) {
        setSelectedVersionsFile(null);
      }
      await loadVaultState();
    } catch (err: unknown) {
      setErrorMsg(err instanceof ApiClientError ? `${err.code}: ${err.message}` : "Delete failed.");
    }
  }

  async function handleShowVersions(file: VaultFileSummary) {
    setErrorMsg(null);
    try {
      const resp = await listVaultFileVersions(file.file_id, 50, 0);
      setSelectedVersionsFile(file);
      setVersions(resp.items);
    } catch (err: unknown) {
      setErrorMsg(err instanceof ApiClientError ? `${err.code}: ${err.message}` : "Failed loading versions.");
    }
  }

  async function handleCleanupExpired() {
    setErrorMsg(null);
    try {
      const res = await cleanupExpiredVaultFiles();
      setStatusMsg(`Retention cleanup deleted ${res.deleted_count} expired Vault file(s).`);
      await loadVaultState();
    } catch (err: unknown) {
      setErrorMsg(err instanceof ApiClientError ? `${err.code}: ${err.message}` : "Cleanup failed.");
    }
  }

  return (
    <div className="section-stack">
      {capabilities ? (
        <section className="panel-card" aria-label="Vault Cryptographic Provider Capabilities">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Probed Vault Runtime Cryptographic Capabilities</h2>
              <p className="panel-subtitle">
                cryptography {capabilities.cryptography_version} | {capabilities.openssl_version}
              </p>
            </div>
            <span
              className={`pill ${capabilities.ml_kem_768_supported ? "pill-ok" : "pill-medium"}`}
            >
              {capabilities.ml_kem_768_supported
                ? `ML-KEM-768 Ready (${capabilities.pqc_kem_provider_name ?? "provider"})`
                : "ML-KEM-768 Unavailable (Fail-Closed on PQC/Hybrid Policy)"}
            </span>
          </div>
          <p className="muted-note">
            Bulk cipher: <strong>AES-256-GCM</strong> | KDF: <strong>HKDF-SHA256</strong> |
            Hybrid X25519+ML-KEM-768:{" "}
            <strong>{capabilities.hybrid_x25519_mlkem768_supported ? "Supported" : "Unavailable"}</strong>
            . Symmetric AES-256-GCM wrapped by a classical KEK is explicitly labeled{" "}
            <code>quantum_vulnerable</code>.
          </p>
        </section>
      ) : null}

      {errorMsg ? (
        <div className="banner banner-error" role="alert">
          {errorMsg}
        </div>
      ) : null}
      {warningMsg ? (
        <div className="banner banner-warn" role="status">
          {warningMsg}
        </div>
      ) : null}
      {statusMsg ? (
        <div className="banner banner-ok" role="status">
          {statusMsg}
        </div>
      ) : null}

      <section className="panel-card" aria-label="Key Encryption Key Lifecycle">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Tenant Key Management &amp; Rotation ({keysTotal})</h2>
            <p className="panel-subtitle">
              DEKs are wrapped under tenant-isolated KEK references; raw secrets never enter DB records
            </p>
          </div>
        </div>

        <form className="report-form" onSubmit={(e) => void handleCreateKey(e)}>
          <label className="form-field">
            <span>Key Alias</span>
            <input
              type="text"
              required
              maxLength={128}
              value={keyAlias}
              onChange={(e) => setKeyAlias(e.target.value)}
            />
          </label>
          <label className="form-field">
            <span>KMS Backend</span>
            <select
              value={backendType}
              onChange={(e) => setBackendType(e.target.value as KeyBackendType)}
            >
              <option value="env_master_key">Env Master KEK (HKDF-SHA256)</option>
              <option value="aws_kms">AWS KMS (Fail-Closed unless configured)</option>
              <option value="hashicorp_vault">HashiCorp Vault Transit</option>
              <option value="pkcs11_hsm">PKCS#11 HSM</option>
            </select>
          </label>
          <label className="form-field">
            <span>Protection Mode</span>
            <select
              value={keyMode}
              onChange={(e) =>
                setKeyMode(e.target.value as "classical" | "hybrid" | "post_quantum")
              }
            >
              <option value="classical">Classical (AES-256-GCM Wrap)</option>
              <option value="hybrid">Hybrid (X25519 + ML-KEM-768)</option>
              <option value="post_quantum">Post-Quantum (ML-KEM-768)</option>
            </select>
          </label>
          <div className="form-actions">
            <button type="submit" className="btn-primary" disabled={keyBusy}>
              {keyBusy ? "Working..." : "Provision KEK"}
            </button>
          </div>
        </form>

        {keysError ? (
          <div className="banner banner-error" role="alert">
            {keysError}
          </div>
        ) : keys.length === 0 ? (
          <div className="chart-empty">No KEK references provisioned for this tenant yet.</div>
        ) : (
          <>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Alias &amp; Version</th>
                    <th>Status</th>
                    <th>Mode &amp; Wrap</th>
                    <th>Provider</th>
                    <th>Dependent Versions</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {keys.map((k) => (
                    <tr key={k.key_id}>
                      <td>
                        <strong>{k.key_alias}</strong> <span className="mono">v{k.key_version}</span>
                      </td>
                      <td>
                        <span
                          className={`pill ${k.status === "active" ? "pill-ok" : k.status === "rotated" ? "pill-medium" : "pill-neutral"}`}
                        >
                          {k.status}
                        </span>
                      </td>
                      <td>
                        {k.protection_mode} ({k.wrap_algorithm}
                        {k.kem_algorithm ? ` / ${k.kem_algorithm}` : ""})
                      </td>
                      <td className="mono">
                        {k.provider_name} {k.provider_version}
                      </td>
                      <td>{k.dependent_version_count}</td>
                      <td>
                        {k.is_active ? (
                          <div className="top-bar-actions">
                            <button
                              type="button"
                              className="btn-secondary"
                              disabled={keyBusy}
                              onClick={() => void handleRotateKey(k.key_alias, false)}
                            >
                              Rotate Key
                            </button>
                            <button
                              type="button"
                              className="btn-secondary"
                              disabled={keyBusy}
                              onClick={() => void handleRotateKey(k.key_alias, true)}
                            >
                              Rotate + Rewrap
                            </button>
                          </div>
                        ) : k.status !== "retired" ? (
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={keyBusy || k.dependent_version_count > 0}
                            onClick={() => void handleRetireKey(k.key_id)}
                          >
                            Retire Key
                          </button>
                        ) : (
                          <span className="muted-sub">Retired</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="top-bar-actions" aria-label="Vault key pagination">
              <span className="muted-note">
                Showing {keysOffset + 1}–{Math.min(keysOffset + keys.length, keysTotal)} of{" "}
                {keysTotal}
              </span>
              <button
                type="button"
                className="btn-secondary"
                disabled={loading || keysOffset === 0}
                onClick={() => setKeysOffset((prev) => Math.max(0, prev - VAULT_PAGE_LIMIT))}
              >
                Previous Keys
              </button>
              <button
                type="button"
                className="btn-secondary"
                disabled={loading || keysOffset + VAULT_PAGE_LIMIT >= keysTotal}
                onClick={() => setKeysOffset((prev) => prev + VAULT_PAGE_LIMIT)}
              >
                Next Keys
              </button>
            </div>
          </>
        )}
      </section>

      <section className="panel-card" aria-label="Encrypted File Upload">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Encrypt &amp; Upload File</h2>
            <p className="panel-subtitle">
              Chunked AES-256-GCM envelope encryption with per-chunk AAD binding and unique 96-bit nonces
            </p>
          </div>
          <button
            type="button"
            className="btn-secondary"
            disabled={loading}
            onClick={() => void handleCleanupExpired()}
          >
            Purge Expired Files
          </button>
        </div>

        <form className="report-form" onSubmit={(e) => void handleUpload(e)}>
          <label className="form-field form-field-wide">
            <span>Select File</span>
            <input
              type="file"
              onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
            />
          </label>
          <label className="form-field">
            <span>KEK Alias</span>
            <input
              type="text"
              required
              value={uploadKeyAlias}
              onChange={(e) => setUploadKeyAlias(e.target.value)}
            />
          </label>
          <label className="form-field">
            <span>Policy Requirement</span>
            <select
              value={policyReq}
              onChange={(e) => setPolicyReq(e.target.value as VaultPolicyRequirement)}
            >
              <option value="classical_allowed">Classical Allowed</option>
              <option value="hybrid_required">Hybrid Required (X25519+ML-KEM-768)</option>
              <option value="pqc_required">PQC Required (ML-KEM-768)</option>
            </select>
          </label>
          <label className="form-field">
            <span>Retention (Days, Optional)</span>
            <input
              type="number"
              min={1}
              max={3650}
              placeholder="Unlimited"
              value={retentionDays}
              onChange={(e) => setRetentionDays(e.target.value)}
            />
          </label>
          <div className="form-actions">
            <button type="submit" className="btn-primary" disabled={uploadBusy || !selectedFile}>
              {uploadBusy ? `Encrypting (${uploadProgress ?? 0}%)...` : "Encrypt & Upload"}
            </button>
          </div>
        </form>

        {uploadProgress !== null ? (
          <div className="bar-track" aria-label="Upload progress">
            <div className="bar-fill" style={{ width: `${uploadProgress}%`, backgroundColor: "#1d4ed8" }} />
          </div>
        ) : null}
      </section>

      <section className="panel-card" aria-label="Encrypted Vault Files">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Encrypted Files ({filesTotal})</h2>
            <p className="panel-subtitle">
              All files remain tenant-isolated; internal storage locations are never exposed
            </p>
          </div>
          <button type="button" className="btn-secondary" onClick={() => void loadVaultState()}>
            Refresh Vault
          </button>
        </div>

        {loading ? (
          <p className="muted-note">Loading Vault inventory...</p>
        ) : filesError ? (
          <div className="banner banner-error" role="alert">
            {filesError}
          </div>
        ) : files.length === 0 ? (
          <div className="chart-empty" role="status">
            No encrypted files stored in this tenant Vault yet.
          </div>
        ) : (
          <>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Filename</th>
                    <th>Version</th>
                    <th>Size</th>
                    <th>Crypto Mode / Readiness</th>
                    <th>KEK Version</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {files.map((file) => (
                    <tr key={file.file_id}>
                      <td>
                        <strong>{file.filename}</strong>
                        <div className="mono muted-sub">{file.content_type}</div>
                      </td>
                      <td>v{file.current_version_number}</td>
                      <td>
                        {file.active_version
                          ? `${(file.active_version.plaintext_size_bytes / 1024).toFixed(1)} KiB`
                          : "—"}
                      </td>
                      <td>
                        {file.active_version ? (
                          <span
                            className={`pill ${file.active_version.quantum_readiness === "quantum_safe" ? "pill-ok" : file.active_version.quantum_readiness === "hybrid" ? "pill-low" : "pill-high"}`}
                          >
                            {file.active_version.protection_mode} /{" "}
                            {file.active_version.quantum_readiness}
                          </span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="mono">
                        {file.active_version ? `v${file.active_version.key_version}` : "—"}
                      </td>
                      <td>
                        <div className="top-bar-actions">
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={() => void handleDownload(file)}
                          >
                            Decrypt &amp; Download
                          </button>
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={() => void handleVerify(file)}
                          >
                            Verify Integrity
                          </button>
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={() => void handleRewrap(file)}
                          >
                            Rewrap DEK
                          </button>
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={() => void handleShowVersions(file)}
                          >
                            Versions
                          </button>
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={() => void handleDelete(file)}
                          >
                            Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="top-bar-actions" aria-label="Vault file pagination">
              <span className="muted-note">
                Showing {filesOffset + 1}–{Math.min(filesOffset + files.length, filesTotal)} of{" "}
                {filesTotal}
              </span>
              <button
                type="button"
                className="btn-secondary"
                disabled={loading || filesOffset === 0}
                onClick={() => setFilesOffset((prev) => Math.max(0, prev - VAULT_PAGE_LIMIT))}
              >
                Previous Files
              </button>
              <button
                type="button"
                className="btn-secondary"
                disabled={loading || filesOffset + VAULT_PAGE_LIMIT >= filesTotal}
                onClick={() => setFilesOffset((prev) => prev + VAULT_PAGE_LIMIT)}
              >
                Next Files
              </button>
            </div>
          </>
        )}
      </section>

      {verifyResult ? (
        <section className="panel-card" aria-label="Vault Integrity Check Result">
          <h3 className="panel-title">
            Integrity Result — Version v{verifyResult.version_number} ({verifyResult.status.toUpperCase()})
          </h3>
          <p className="muted-note">
            {verifyResult.detail} | Chunks verified: {verifyResult.verified_chunks} |
            Ciphertext SHA-256: {String(verifyResult.ciphertext_digest_matched)} | AEAD Tags:{" "}
            {String(verifyResult.aead_tags_verified)} | Plaintext SHA-256:{" "}
            {String(verifyResult.plaintext_digest_matched)}
          </p>
        </section>
      ) : null}

      {selectedVersionsFile ? (
        <section className="panel-card" aria-label="Vault Version History">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">
                Version History — {selectedVersionsFile.filename}
              </h3>
            </div>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => setSelectedVersionsFile(null)}
            >
              Close
            </button>
          </div>
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Version</th>
                  <th>Status</th>
                  <th>AEAD / Wrap</th>
                  <th>Mode / Readiness</th>
                  <th>Plaintext SHA-256</th>
                  <th>Created (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {versions.map((ver) => (
                  <tr key={ver.version_id}>
                    <td>v{ver.version_number}</td>
                    <td>{ver.status}</td>
                    <td className="mono">
                      {ver.aead_algorithm} / {ver.wrap_algorithm}
                    </td>
                    <td>
                      {ver.protection_mode} / {ver.quantum_readiness}
                    </td>
                    <td className="mono">{ver.plaintext_sha256.slice(0, 16)}...</td>
                    <td className="mono">{new Date(ver.created_at).toISOString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}
    </div>
  );
}
