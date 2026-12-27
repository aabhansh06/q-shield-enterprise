import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  acknowledgeCommMessage,
  addCommParticipant,
  ApiClientError,
  archiveConversation,
  createConversation,
  establishCommSession,
  fetchCommCapabilities,
  listCommKeyEvents,
  listCommMessages,
  listCommParticipants,
  listCommSessions,
  listConversations,
  removeCommParticipant,
  revokeCommSession,
  rotateCommSession,
  sendCommMessage,
} from "../../services/apiClient";
import type {
  CommKeyEventSummary,
  CommMessageSummary,
  CommPolicyRequirement,
  CommSessionSummary,
  CommunicationCryptoCapabilities,
  ConversationSummary,
  ParticipantRole,
  ParticipantSummary,
} from "../../types/api";

export const COMM_PAGE_LIMIT = 20;

export interface CommunicationsInitialViewState {
  capabilities?: CommunicationCryptoCapabilities | null;
  conversations?: ConversationSummary[];
  conversationsTotal?: number;
  conversationsOffset?: number;
  selectedConversation?: ConversationSummary | null;
  participants?: ParticipantSummary[];
  sessions?: CommSessionSummary[];
  keyEvents?: CommKeyEventSummary[];
  messages?: CommMessageSummary[];
  messagesTotal?: number;
  loading?: boolean;
  detailLoading?: boolean;
  errorMsg?: string | null;
  detailErrorMsg?: string | null;
  statusMsg?: string | null;
}

function formatCommError(err: unknown, permissionHint: string, fallback: string): string {
  if (err instanceof ApiClientError) {
    if (err.status === 401) {
      return `Authentication required: ${err.message}`;
    }
    if (err.status === 403) {
      return `Permission / membership denied (${permissionHint}): ${err.message}`;
    }
    return `${err.code}: ${err.message}`;
  }
  return fallback;
}

export function CommunicationsSection({
  initialState,
  refreshNonce = 0,
}: {
  initialState?: CommunicationsInitialViewState;
  refreshNonce?: number;
} = {}) {
  const [capabilities, setCapabilities] = useState<CommunicationCryptoCapabilities | null>(
    initialState?.capabilities ?? null,
  );
  const [conversations, setConversations] = useState<ConversationSummary[]>(
    initialState?.conversations ?? [],
  );
  const [conversationsTotal, setConversationsTotal] = useState<number>(
    initialState?.conversationsTotal ?? 0,
  );
  const [conversationsOffset, setConversationsOffset] = useState<number>(
    initialState?.conversationsOffset ?? 0,
  );

  const [selectedConversation, setSelectedConversation] = useState<ConversationSummary | null>(
    initialState?.selectedConversation ?? null,
  );
  const [participants, setParticipants] = useState<ParticipantSummary[]>(
    initialState?.participants ?? [],
  );
  const [sessions, setSessions] = useState<CommSessionSummary[]>(initialState?.sessions ?? []);
  const [keyEvents, setKeyEvents] = useState<CommKeyEventSummary[]>(initialState?.keyEvents ?? []);
  const [messages, setMessages] = useState<CommMessageSummary[]>(initialState?.messages ?? []);
  const [messagesTotal, setMessagesTotal] = useState<number>(initialState?.messagesTotal ?? 0);

  const [loading, setLoading] = useState<boolean>(initialState?.loading ?? true);
  const [detailLoading, setDetailLoading] = useState<boolean>(initialState?.detailLoading ?? false);
  const [errorMsg, setErrorMsg] = useState<string | null>(initialState?.errorMsg ?? null);
  const [detailErrorMsg, setDetailErrorMsg] = useState<string | null>(
    initialState?.detailErrorMsg ?? null,
  );
  const [statusMsg, setStatusMsg] = useState<string | null>(initialState?.statusMsg ?? null);

  // Create conversation form
  const [title, setTitle] = useState<string>("");
  const [policyReq, setPolicyReq] = useState<CommPolicyRequirement>("classical_allowed");
  const [initialMembers, setInitialMembers] = useState<string>("");
  const [retentionDays, setRetentionDays] = useState<string>("");
  const [createBusy, setCreateBusy] = useState<boolean>(false);

  // Participant form
  const [newMemberId, setNewMemberId] = useState<string>("");
  const [newMemberRole, setNewMemberRole] = useState<ParticipantRole>("member");
  const [partBusy, setPartBusy] = useState<boolean>(false);

  // Session form
  const [sessionMode, setSessionMode] = useState<"classical" | "hybrid" | "post_quantum">(
    "classical",
  );
  const [sessionBusy, setSessionBusy] = useState<boolean>(false);

  // Message form
  const [messageBody, setMessageBody] = useState<string>("");
  const [messageBusy, setMessageBusy] = useState<boolean>(false);

  const loadConversationsList = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    const [capsRes, listRes] = await Promise.allSettled([
      fetchCommCapabilities(),
      listConversations(COMM_PAGE_LIMIT, conversationsOffset),
    ]);

    if (capsRes.status === "fulfilled") {
      setCapabilities(capsRes.value);
    } else {
      setCapabilities(null);
      setErrorMsg(
        formatCommError(
          capsRes.reason,
          "comm:conversation:read",
          "Unable to probe communications cryptographic capabilities.",
        ),
      );
    }

    if (listRes.status === "fulfilled") {
      setConversations(listRes.value.items);
      setConversationsTotal(listRes.value.total);
    } else {
      setConversations([]);
      setConversationsTotal(0);
      setErrorMsg((prev) =>
        prev
          ? prev
          : formatCommError(
              listRes.reason,
              "comm:conversation:read",
              "Unable to load tenant secure conversations.",
            ),
      );
    }
    setLoading(false);
  }, [conversationsOffset]);

  const loadConversationDetails = useCallback(async (conv: ConversationSummary) => {
    setSelectedConversation(conv);
    setDetailLoading(true);
    setDetailErrorMsg(null);

    const [partRes, sessRes, kevRes, msgRes] = await Promise.allSettled([
      listCommParticipants(conv.conversation_id),
      listCommSessions(conv.conversation_id, 50, 0),
      listCommKeyEvents(conv.conversation_id, 50, 0),
      listCommMessages(conv.conversation_id, 50, 0),
    ]);

    if (partRes.status === "fulfilled") {
      setParticipants(partRes.value.items);
    } else {
      setParticipants([]);
      setDetailErrorMsg(
        formatCommError(
          partRes.reason,
          "comm:conversation:read",
          "Unable to load conversation participants.",
        ),
      );
    }

    if (sessRes.status === "fulfilled") {
      setSessions(sessRes.value.items);
    } else {
      setSessions([]);
    }

    if (kevRes.status === "fulfilled") {
      setKeyEvents(kevRes.value.items);
    } else {
      setKeyEvents([]);
    }

    if (msgRes.status === "fulfilled") {
      setMessages(msgRes.value.items);
      setMessagesTotal(msgRes.value.total);
    } else {
      setMessages([]);
      setMessagesTotal(0);
      setDetailErrorMsg((prev) =>
        prev
          ? prev
          : formatCommError(
              msgRes.reason,
              "comm:message:read",
              "Unable to decrypt conversation messages.",
            ),
      );
    }

    setDetailLoading(false);
  }, []);

  useEffect(() => {
    if (initialState !== undefined) return;
    void loadConversationsList();
  }, [initialState, loadConversationsList, refreshNonce]);

  async function handleCreateConversation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCreateBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const members = initialMembers
        .split(",")
        .map((m) => m.trim())
        .filter(Boolean);
      const retParsed = retentionDays.trim() ? Number(retentionDays.trim()) : null;
      const created = await createConversation({
        title: title.trim(),
        policy_requirement: policyReq,
        retention_days: retParsed,
        initial_participant_actor_ids: members,
      });
      setTitle("");
      setInitialMembers("");
      setRetentionDays("");
      setStatusMsg(
        `Created conversation '${created.title}' (${created.policy_requirement}, ${created.participant_count} participant(s)).`,
      );
      await loadConversationsList();
      await loadConversationDetails(created);
    } catch (err: unknown) {
      setErrorMsg(
        formatCommError(err, "comm:conversation:write", "Failed creating secure conversation."),
      );
    } finally {
      setCreateBusy(false);
    }
  }

  async function handleArchiveConversation(conv: ConversationSummary) {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const archived = await archiveConversation(conv.conversation_id);
      setStatusMsg(`Archived '${archived.title}'. Active session closed; new messages blocked.`);
      await loadConversationsList();
      await loadConversationDetails(archived);
    } catch (err: unknown) {
      setErrorMsg(
        formatCommError(err, "comm:conversation:write", "Failed archiving conversation."),
      );
    }
  }

  async function handleAddParticipant(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedConversation) {
      return;
    }
    setPartBusy(true);
    setDetailErrorMsg(null);
    setStatusMsg(null);
    try {
      const added = await addCommParticipant(selectedConversation.conversation_id, {
        actor_id: newMemberId.trim(),
        role: newMemberRole,
      });
      setNewMemberId("");
      setStatusMsg(`Added '${added.actor_id}' (${added.role}) to conversation.`);
      await loadConversationDetails(selectedConversation);
      await loadConversationsList();
    } catch (err: unknown) {
      setDetailErrorMsg(
        formatCommError(err, "comm:participant:write", "Failed adding participant."),
      );
    } finally {
      setPartBusy(false);
    }
  }

  async function handleRemoveParticipant(actorId: string) {
    if (!selectedConversation) {
      return;
    }
    setPartBusy(true);
    setDetailErrorMsg(null);
    setStatusMsg(null);
    try {
      const removed = await removeCommParticipant(selectedConversation.conversation_id, actorId);
      setStatusMsg(`Removed participant '${removed.actor_id}' from conversation.`);
      await loadConversationDetails(selectedConversation);
      await loadConversationsList();
    } catch (err: unknown) {
      setDetailErrorMsg(
        formatCommError(err, "comm:participant:write", "Failed removing participant."),
      );
    } finally {
      setPartBusy(false);
    }
  }

  async function handleEstablishOrRotateSession(isRotate: boolean) {
    if (!selectedConversation) {
      return;
    }
    setSessionBusy(true);
    setDetailErrorMsg(null);
    setStatusMsg(null);
    try {
      const kex =
        sessionMode === "hybrid"
          ? "X25519MLKEM768"
          : sessionMode === "post_quantum"
            ? "ML-KEM-768"
            : "X25519";
      const res = isRotate
        ? await rotateCommSession(selectedConversation.conversation_id, {
            protection_mode: sessionMode,
            key_exchange_algorithm: kex,
          })
        : await establishCommSession(selectedConversation.conversation_id, {
            protection_mode: sessionMode,
            key_exchange_algorithm: kex,
          });
      setStatusMsg(
        `${isRotate ? "Rotated" : "Established"} session epoch #${res.key_epoch} (${res.protection_mode} / ${res.quantum_readiness} / ${res.key_exchange_algorithm}).`,
      );
      await loadConversationsList();
      await loadConversationDetails({ ...selectedConversation, active_session: res });
    } catch (err: unknown) {
      setDetailErrorMsg(
        formatCommError(err, "comm:session:write", "Session key operation failed."),
      );
    } finally {
      setSessionBusy(false);
    }
  }

  async function handleRevokeSession(sessionId: string) {
    if (!selectedConversation) {
      return;
    }
    setSessionBusy(true);
    setDetailErrorMsg(null);
    setStatusMsg(null);
    try {
      const rev = await revokeCommSession(selectedConversation.conversation_id, sessionId, {
        reason: "operator_ui_revocation",
      });
      setStatusMsg(`Revoked session epoch #${rev.key_epoch}. Key access permanently disabled.`);
      await loadConversationsList();
      await loadConversationDetails(selectedConversation);
    } catch (err: unknown) {
      setDetailErrorMsg(
        formatCommError(err, "comm:session:write", "Failed revoking session key."),
      );
    } finally {
      setSessionBusy(false);
    }
  }

  async function handleSendMessage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedConversation || !messageBody.trim()) {
      return;
    }
    setMessageBusy(true);
    setDetailErrorMsg(null);
    setStatusMsg(null);
    try {
      const sent = await sendCommMessage(selectedConversation.conversation_id, {
        body: messageBody,
      });
      setMessageBody("");
      setStatusMsg(
        `Encrypted message #${sent.sequence_number} (epoch ${sent.key_epoch}, ${sent.aead_algorithm}).`,
      );
      await loadConversationDetails(selectedConversation);
    } catch (err: unknown) {
      setDetailErrorMsg(
        formatCommError(err, "comm:message:write", "Failed encrypting and sending message."),
      );
    } finally {
      setMessageBusy(false);
    }
  }

  async function handleAcknowledge(messageId: string) {
    if (!selectedConversation) {
      return;
    }
    setDetailErrorMsg(null);
    try {
      const acked = await acknowledgeCommMessage(selectedConversation.conversation_id, messageId);
      setStatusMsg(`Acknowledged message seq #${acked.sequence_number}.`);
      await loadConversationDetails(selectedConversation);
    } catch (err: unknown) {
      setDetailErrorMsg(
        formatCommError(err, "comm:message:write", "Failed acknowledging delivery."),
      );
    }
  }

  return (
    <div className="section-stack">
      {capabilities ? (
        <section className="panel-card" aria-label="Communications Cryptographic Capabilities">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Probed Communications Cryptographic Capabilities</h2>
              <p className="panel-subtitle">
                cryptography {capabilities.cryptography_version} | {capabilities.openssl_version} |
                Model: <code>{capabilities.security_model}</code> (not client-held E2EE)
              </p>
            </div>
            <span
              className={`pill ${capabilities.ml_kem_768_supported ? "pill-ok" : "pill-medium"}`}
            >
              {capabilities.ml_kem_768_supported
                ? `Hybrid/ML-KEM-768 Ready (${capabilities.pqc_kem_provider_name ?? "provider"})`
                : "ML-KEM-768 Unavailable (Fails Closed on Hybrid/PQC Policy)"}
            </span>
          </div>
          <p className="muted-note">
            Session AEAD: <strong>AES-256-GCM</strong> | KDF: <strong>HKDF-SHA256</strong> |
            Classical X25519 sessions are explicitly labeled <code>quantum_vulnerable</code>.
          </p>
        </section>
      ) : null}

      {errorMsg ? (
        <div className="banner banner-error" role="alert">
          {errorMsg}
        </div>
      ) : null}
      {statusMsg ? (
        <div className="banner banner-ok" role="status">
          {statusMsg}
        </div>
      ) : null}

      <section className="panel-card" aria-label="Create Secure Conversation">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Create Secure Conversation</h2>
            <p className="panel-subtitle">
              Enforces participant membership, anti-downgrade policy, and unique session nonces
            </p>
          </div>
        </div>
        <form className="report-form" onSubmit={(e) => void handleCreateConversation(e)}>
          <label className="form-field form-field-wide">
            <span>Conversation Title</span>
            <input
              type="text"
              required
              maxLength={180}
              placeholder="Incident Response — Key Rotation Channel"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </label>
          <label className="form-field">
            <span>Crypto Policy Gate</span>
            <select
              value={policyReq}
              onChange={(e) => setPolicyReq(e.target.value as CommPolicyRequirement)}
            >
              <option value="classical_allowed">Classical Allowed (X25519 Baseline)</option>
              <option value="hybrid_required">Hybrid Required (X25519+ML-KEM-768)</option>
              <option value="pqc_required">PQC Required (ML-KEM-768)</option>
            </select>
          </label>
          <label className="form-field">
            <span>Initial Member Actor IDs (Comma-Separated)</span>
            <input
              type="text"
              placeholder="sec-analyst-1, sec-lead-2"
              value={initialMembers}
              onChange={(e) => setInitialMembers(e.target.value)}
            />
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
            <button type="submit" className="btn-primary" disabled={createBusy || !title.trim()}>
              {createBusy ? "Creating..." : "Create Conversation"}
            </button>
          </div>
        </form>
      </section>

      <section className="panel-card" aria-label="Tenant Conversations">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Authorized Conversations ({conversationsTotal})</h2>
            <p className="panel-subtitle">
              Scoped to verified tenant &amp; active participant membership; plaintext never stored
            </p>
          </div>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => void loadConversationsList()}
          >
            Refresh Conversations
          </button>
        </div>

        {loading ? (
          <p className="muted-note">Loading secure conversations...</p>
        ) : errorMsg && conversations.length === 0 ? (
          <div className="chart-empty" role="status">
            Conversations unavailable due to authorization or backend error above.
          </div>
        ) : conversations.length === 0 ? (
          <div className="chart-empty" role="status">
            No conversations found for your authenticated identity in this tenant.
          </div>
        ) : (
          <>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Title</th>
                    <th>Status</th>
                    <th>Policy Gate</th>
                    <th>Active Session / Readiness</th>
                    <th>Members</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {conversations.map((conv) => (
                    <tr key={conv.conversation_id}>
                      <td>
                        <strong>{conv.title}</strong>
                      </td>
                      <td>
                        <span
                          className={`pill ${conv.status === "active" ? "pill-ok" : "pill-neutral"}`}
                        >
                          {conv.status}
                        </span>
                      </td>
                      <td className="mono">{conv.policy_requirement}</td>
                      <td>
                        {conv.active_session ? (
                          <span
                            className={`pill ${conv.active_session.quantum_readiness === "quantum_safe" ? "pill-ok" : conv.active_session.quantum_readiness === "hybrid" ? "pill-low" : "pill-high"}`}
                          >
                            Epoch #{conv.active_session.key_epoch} ({conv.active_session.protection_mode}{" "}
                            / {conv.active_session.quantum_readiness})
                          </span>
                        ) : (
                          <span className="pill pill-neutral">No Active Session</span>
                        )}
                      </td>
                      <td>{conv.participant_count}</td>
                      <td>
                        <div className="top-bar-actions">
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={() => void loadConversationDetails(conv)}
                          >
                            Open Channel
                          </button>
                          {conv.status === "active" ? (
                            <button
                              type="button"
                              className="btn-secondary"
                              onClick={() => void handleArchiveConversation(conv)}
                            >
                              Archive
                            </button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="top-bar-actions" aria-label="Conversation pagination">
              <span className="muted-note">
                Showing {conversationsOffset + 1}–
                {Math.min(conversationsOffset + conversations.length, conversationsTotal)} of{" "}
                {conversationsTotal}
              </span>
              <button
                type="button"
                className="btn-secondary"
                disabled={loading || conversationsOffset === 0}
                onClick={() =>
                  setConversationsOffset((prev) => Math.max(0, prev - COMM_PAGE_LIMIT))
                }
              >
                Previous Conversations
              </button>
              <button
                type="button"
                className="btn-secondary"
                disabled={loading || conversationsOffset + COMM_PAGE_LIMIT >= conversationsTotal}
                onClick={() => setConversationsOffset((prev) => prev + COMM_PAGE_LIMIT)}
              >
                Next Conversations
              </button>
            </div>
          </>
        )}
      </section>

      {selectedConversation ? (
        <section className="panel-card" aria-label="Active Conversation Workspace">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Channel: {selectedConversation.title}</h2>
              <p className="panel-subtitle">
                Status: <strong>{selectedConversation.status}</strong> | Policy:{" "}
                <code>{selectedConversation.policy_requirement}</code> | Messages ({messagesTotal})
              </p>
            </div>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => setSelectedConversation(null)}
            >
              Close Channel
            </button>
          </div>

          {detailErrorMsg ? (
            <div className="banner banner-error" role="alert">
              {detailErrorMsg}
            </div>
          ) : null}
          {detailLoading ? <p className="muted-note">Synchronizing session &amp; messages...</p> : null}

          <div className="report-form">
            <label className="form-field">
              <span>Session Key Mode</span>
              <select
                value={sessionMode}
                onChange={(e) =>
                  setSessionMode(e.target.value as "classical" | "hybrid" | "post_quantum")
                }
              >
                <option value="classical">Classical (X25519 — Quantum Vulnerable)</option>
                <option value="hybrid">Hybrid (X25519 + ML-KEM-768)</option>
                <option value="post_quantum">Post-Quantum (ML-KEM-768)</option>
              </select>
            </label>
            <div className="form-actions">
              <button
                type="button"
                className="btn-primary"
                disabled={sessionBusy || selectedConversation.status !== "active"}
                onClick={() => void handleEstablishOrRotateSession(Boolean(selectedConversation.active_session))}
              >
                {selectedConversation.active_session
                  ? "Rotate Session Key"
                  : "Establish Session Key"}
              </button>
            </div>
          </div>

          <h3>Participants ({participants.length})</h3>
          <form className="report-form" onSubmit={(e) => void handleAddParticipant(e)}>
            <label className="form-field">
              <span>Actor ID</span>
              <input
                type="text"
                required
                placeholder="operator-alice"
                value={newMemberId}
                onChange={(e) => setNewMemberId(e.target.value)}
              />
            </label>
            <label className="form-field">
              <span>Role</span>
              <select
                value={newMemberRole}
                onChange={(e) => setNewMemberRole(e.target.value as ParticipantRole)}
              >
                <option value="member">Member</option>
                <option value="owner">Owner</option>
                <option value="viewer">Viewer</option>
              </select>
            </label>
            <div className="form-actions">
              <button
                type="submit"
                className="btn-secondary"
                disabled={partBusy || selectedConversation.status !== "active"}
              >
                Add Participant
              </button>
            </div>
          </form>

          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Actor ID</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {participants.map((p) => (
                  <tr key={p.participant_id}>
                    <td className="mono">{p.actor_id}</td>
                    <td>{p.role}</td>
                    <td>{p.status}</td>
                    <td>
                      {p.status === "active" && selectedConversation.status === "active" ? (
                        <button
                          type="button"
                          className="btn-secondary"
                          disabled={partBusy}
                          onClick={() => void handleRemoveParticipant(p.actor_id)}
                        >
                          Remove
                        </button>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <h3>Messages ({messagesTotal})</h3>
          <form className="report-form" onSubmit={(e) => void handleSendMessage(e)}>
            <label className="form-field form-field-wide">
              <span>Message Body (Encrypted immediately with AES-256-GCM before storage)</span>
              <input
                type="text"
                required
                placeholder="Type authenticated message..."
                value={messageBody}
                onChange={(e) => setMessageBody(e.target.value)}
              />
            </label>
            <div className="form-actions">
              <button
                type="submit"
                className="btn-primary"
                disabled={
                  messageBusy ||
                  selectedConversation.status !== "active" ||
                  !messageBody.trim()
                }
              >
                {messageBusy ? "Encrypting..." : "Encrypt & Send"}
              </button>
            </div>
          </form>

          {messages.length === 0 ? (
            <div className="chart-empty">No encrypted messages in this conversation yet.</div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Seq / Epoch</th>
                    <th>Sender</th>
                    <th>Decrypted Message / Status</th>
                    <th>Crypto Posture</th>
                    <th>Delivery</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {messages.map((m) => (
                    <tr key={m.message_id}>
                      <td className="mono">
                        #{m.sequence_number} (e{m.key_epoch})
                      </td>
                      <td className="mono">{m.sender_actor_id}</td>
                      <td>
                        {m.decryption_status === "verified" ? (
                          <span>{m.body}</span>
                        ) : (
                          <span className="pill pill-high">
                            Session Key Revoked — Decryption Blocked
                          </span>
                        )}
                      </td>
                      <td>
                        <span
                          className={`pill ${m.quantum_readiness === "quantum_safe" ? "pill-ok" : m.quantum_readiness === "hybrid" ? "pill-low" : "pill-high"}`}
                        >
                          {m.protection_mode} / {m.quantum_readiness} ({m.key_exchange_algorithm})
                        </span>
                      </td>
                      <td>{m.delivery_status}</td>
                      <td>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={() => void handleAcknowledge(m.message_id)}
                        >
                          Acknowledge
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <h3>Sessions &amp; Key Rotation History ({sessions.length})</h3>
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Epoch</th>
                  <th>Status</th>
                  <th>KEX / AEAD</th>
                  <th>Readiness</th>
                  <th>Expires (UTC)</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.session_id}>
                    <td className="mono">epoch #{s.key_epoch}</td>
                    <td>{s.status}</td>
                    <td className="mono">
                      {s.key_exchange_algorithm} / {s.aead_algorithm}
                    </td>
                    <td>{s.quantum_readiness}</td>
                    <td className="mono">{new Date(s.expires_at).toISOString()}</td>
                    <td>
                      {s.status !== "revoked" ? (
                        <button
                          type="button"
                          className="btn-secondary"
                          disabled={sessionBusy}
                          onClick={() => void handleRevokeSession(s.session_id)}
                        >
                          Revoke Key
                        </button>
                      ) : (
                        <span className="muted-sub">Revoked</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <h3>Key Lifecycle Audit Events ({keyEvents.length})</h3>
          {keyEvents.length === 0 ? (
            <p className="muted-note">No session key events recorded yet.</p>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Mode / KEX</th>
                    <th>Actor</th>
                    <th>Timestamp (UTC)</th>
                  </tr>
                </thead>
                <tbody>
                  {keyEvents.map((ev) => (
                    <tr key={ev.event_id}>
                      <td>{ev.event_type}</td>
                      <td className="mono">
                        {ev.protection_mode} ({ev.key_exchange_algorithm})
                      </td>
                      <td className="mono">{ev.actor_id ?? "system"}</td>
                      <td className="mono">{new Date(ev.created_at).toISOString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}
    </div>
  );
}
