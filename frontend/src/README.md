# Q-Shield Enterprise Frontend

React + TypeScript + Vite single-page application structured by domain features mirroring the backend modular monolith:

- `src/features/discovery/` — Cryptographic Discovery and CBOM views
- `src/features/crypto/` — Cryptographic Engine catalog & policy views
- `src/features/tls/` — TLS Laboratory experiment views
- `src/features/validation/` — Security Validation findings views
- `src/features/audit/` — Audit and Compliance log/evidence views
- `src/services/apiClient.ts` — Typed `/api/v1` HTTP client with structured `ApiClientError` handling
- `src/types/api.ts` — Shared API contract types

## Boundary Rules

- Feature modules communicate with the backend exclusively through `src/services/apiClient.ts` and `/api/v1` endpoints.
- Never store secrets or credentials in client-side source or Vite `VITE_*` variables.
- Never display synthetic or fallback security ratings when backend endpoints fail or are unimplemented.
