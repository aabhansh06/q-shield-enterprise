"""Enterprise PQC-ready Secure Communications Engine module.

Allowed module dependencies: crypto_engine, vault, audit.
"""

from app.modules.communications.contracts import (
    MAX_COMM_MESSAGE_BYTES,
    MAX_COMM_RETENTION_DAYS,
    MAX_COMM_TITLE_LENGTH,
    AcknowledgeMessageRequest,
    AddParticipantRequest,
    CommKeyEventSummary,
    CommKeyEventType,
    CommMessageSummary,
    CommPolicyRequirement,
    CommSessionStatus,
    CommSessionSummary,
    CommunicationCryptoCapabilities,
    CommunicationsPort,
    CommunicationsPostureSummary,
    ConversationStatus,
    ConversationSummary,
    CreateConversationRequest,
    EstablishSessionRequest,
    HybridKeyEstablishmentResult,
    KeyEstablishmentProvider,
    MessageDecryptionStatus,
    MessageDeliveryStatus,
    ParticipantRole,
    ParticipantStatus,
    ParticipantSummary,
    RevokeSessionRequest,
    SendEncryptedMessageRequest,
)
from app.modules.communications.crypto import (
    DomainSeparatedKeyEstablishmentProvider,
    probe_communication_capabilities,
)
from app.modules.communications.repository import CommunicationsRepository
from app.modules.communications.service import (
    CommunicationsService,
    read_communications_posture_summary,
)

__all__ = [
    "MAX_COMM_MESSAGE_BYTES",
    "MAX_COMM_RETENTION_DAYS",
    "MAX_COMM_TITLE_LENGTH",
    "AcknowledgeMessageRequest",
    "AddParticipantRequest",
    "CommKeyEventSummary",
    "CommKeyEventType",
    "CommMessageSummary",
    "CommPolicyRequirement",
    "CommSessionStatus",
    "CommSessionSummary",
    "CommunicationCryptoCapabilities",
    "CommunicationsPort",
    "CommunicationsPostureSummary",
    "CommunicationsRepository",
    "CommunicationsService",
    "ConversationStatus",
    "ConversationSummary",
    "CreateConversationRequest",
    "DomainSeparatedKeyEstablishmentProvider",
    "EstablishSessionRequest",
    "HybridKeyEstablishmentResult",
    "KeyEstablishmentProvider",
    "MessageDecryptionStatus",
    "MessageDeliveryStatus",
    "ParticipantRole",
    "ParticipantStatus",
    "ParticipantSummary",
    "RevokeSessionRequest",
    "SendEncryptedMessageRequest",
    "probe_communication_capabilities",
    "read_communications_posture_summary",
]
