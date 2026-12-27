Create a permanent AGENTS.md file at the root of the Q-Shield Enterprise repository.

This file must define mandatory engineering rules for every future AI-assisted development task.

Rules:

1. ALWAYS inspect the existing repository before creating or modifying anything.
2. NEVER create duplicate files, folders, modules, components, functions, classes, configurations or documentation.
3. ALWAYS reuse existing implementations where appropriate.
4. NEVER install a dependency without checking whether an existing dependency already provides the required functionality.
5. Avoid unnecessary dependencies and redundant abstractions.
6. NEVER overwrite existing work without inspecting it and understanding its purpose.
7. Implement only what the current task requires. Do not independently expand the scope.
8. Follow modular architecture and clear separation of concerns.
9. No hardcoded secrets, credentials, API keys, cryptographic keys or environment-specific configurations.
10. Never create fake functionality, simulated security results presented as real, or fabricated test results.
11. Every code change must include appropriate unit and integration tests. Add security tests where relevant.
12. Follow test-driven development wherever practical.
13. Run relevant tests, linting and type checks after changes.
14. Never skip or disable failing tests merely to obtain a passing result.
15. Investigate root causes before changing code or configuration.
16. Preserve existing naming conventions, formatting and project architecture.
17. Update documentation only when the implementation or architecture actually changes.
18. Do not introduce microservices, Kubernetes or unnecessary infrastructure without explicit approval.
19. Before implementation, provide a concise plan listing existing files to reuse and files that genuinely need modification or creation.
20. After implementation, report changed files, dependencies, tests and actual results.

MANDATORY STOP RULE:
If the requested functionality already exists, STOP and report its location instead of implementing it again.
If requirements are unclear or a change could cause architectural duplication, ask before proceeding.

Do not modify application code while creating this rule file.

---

## Post-Quantum Cryptography (PQC) Engineering Rules

These rules are mandatory for all cryptographic, discovery, TLS laboratory, validation, and audit work in Q-Shield Enterprise and apply alongside Rules 1-20 above.

### Approved Standard Primitives and Strict Responsibilities

1. **ML-KEM (FIPS 203)** — Key encapsulation mechanism (KEM) for establishing shared secrets (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`). NEVER use ML-KEM for direct bulk data encryption or digital signatures; derive symmetric keys from encapsulated shared secrets via an approved KDF.
2. **ML-DSA (FIPS 204)** — Lattice-based digital signature scheme (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) for authentication, integrity, artifact signing, and certificate signatures. NEVER use ML-DSA for encryption or key establishment.
3. **SLH-DSA (FIPS 205)** — Stateless hash-based digital signature scheme (`SLH-DSA-SHA2-*` / `SLH-DSA-SHAKE-*`) for conservative, long-lived trust anchors (root CAs, firmware/release signing, long-term audit evidence) where minimal mathematical assumptions are preferred over signature size or speed. NEVER use SLH-DSA for encryption or key establishment.
4. **AES-256-GCM** — Symmetric authenticated encryption with associated data (AEAD) for bulk confidentiality and integrity using KDF-derived 256-bit keys and strictly unique nonces. Symmetric encryption does NOT make a system quantum-safe if keys are established or wrapped with quantum-vulnerable asymmetric algorithms.
5. **X25519** — Classical elliptic-curve Diffie-Hellman key agreement used ONLY as the classical component in hybrid key establishment (e.g., `X25519MLKEM768`) or explicitly labeled classical baselines. NEVER classify standalone X25519 as quantum-safe.

### Mandatory Cryptographic Rules

PQC-1. Never implement custom cryptographic algorithms, primitives, modes, or hand-rolled protocol state machines.
PQC-2. Never confuse key encapsulation (KEM) with direct data encryption; always separate key establishment, KDF expansion, AEAD encryption, and signing.
PQC-3. Never claim a system, endpoint, or artifact is quantum-safe merely because it uses AES-256 (or SHA-256/SHA-384). Evaluate the full cryptographic chain, including key establishment, wrapping, and signatures.
PQC-4. Explicitly classify and label every cryptographic capability, observation, and policy rule as `classical`, `hybrid`, `post_quantum`, or `unknown`.
PQC-5. Never silently downgrade from post-quantum or hybrid cryptography to classical cryptography. Downgrades or peer non-support must fail closed when policy requires PQC/hybrid, or be surfaced and audited as an explicit downgrade/compatibility finding.
PQC-6. Use only approved, actively maintained cryptographic and TLS libraries; never bypass library verification checks or assume PQC support exists in a runtime without probing/checking library capabilities.
PQC-7. Validate algorithm identifiers, FIPS parameter sets, key lengths, AEAD nonce/AAD discipline, and protocol interoperability before recording passing validation outcomes.
PQC-8. Protect all private keys, KEM decapsulation keys, signing keys, and symmetric secrets through dedicated key management boundaries (Vault/KMS/HSM in production; environment secrets in dev) and strict lifecycle controls (extending Rule 9).
PQC-9. Never hardcode cryptographic policies, compliance thresholds, or algorithm selections in application logic; manage policies declaratively and version them through `crypto_engine`.
PQC-10. Record canonical algorithm identifiers (FIPS names, IANA code points, OIDs), parameter sets, cryptographic mode (`classical`/`hybrid`/`post_quantum`), library/provider versions, and verifiable evidence for every cryptographic operation, probe, and assessment.
PQC-11. Do not assume any TLS client, server, middlebox, or cryptographic library supports PQC or hybrid key exchange; probe and report actual negotiated behavior accurately.
PQC-12. Do not claim production readiness for any PQC workflow without cross-implementation interoperability testing and formal security review.

### Cryptographic Domain Boundaries

- **Cryptographic Discovery and CBOM (`discovery`)**: Inventories observed cryptographic assets (algorithms, OIDs, key sizes, certificates, libraries, configs) into CBOM records. Must NOT execute signing/encryption keys or emit speculative quantum-safety ratings without `crypto_engine` evaluation.
- **Key Establishment (`crypto_engine` / protocol layer)**: Performs or models asymmetric key agreement (`X25519`) and key encapsulation (`ML-KEM`, hybrid `X25519+ML-KEM`) plus KDF key derivation. Strictly separate from bulk data encryption and digital signatures.
- **Symmetric Encryption (`crypto_engine`)**: Handles bulk data confidentiality and integrity (`AES-256-GCM`) with strict key-derivation and nonce-uniqueness invariants. Never substitutes for quantum-safe key exchange or signatures.
- **Digital Signatures (`crypto_engine` / `audit`)**: Handles authentication and non-repudiation (`ML-DSA`, `SLH-DSA`, or explicitly marked classical/transition signatures). Separated from key establishment and encryption.
- **TLS Hybrid Key Exchange (`tls_lab`)**: Performs controlled, SSRF-guarded TLS handshake observation and negotiation experiments (e.g., `X25519MLKEM768` vs fallback), capturing negotiated TLS version, cipher suite, key-exchange group, peer verification, and downgrade behavior.
- **PQC Certificates and PKI Migration (`discovery` + `crypto_engine` + `validation`)**: Evaluates X.509 certificate public keys, signature algorithms, chain trust anchors, composite/hybrid vs pure-PQC certificate profiles, and CA/HSM/client compatibility independently from ephemeral TLS key exchange.
