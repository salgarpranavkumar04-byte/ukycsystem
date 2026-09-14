# uKYC — Phase 0: Known Issues

| # | Description | Phase to resolve | Blocked by |
|---|---|---|---|
| KI-1 | `SECRETS_PATH` config field is accepted but unused — no code reads secrets from it. The field exists solely as a placeholder for Phase 2's OpenBao/KMS integration. | Phase 2 | — |
| KI-2 | Go module path uses `ukyc/services/api-gateway` (local) instead of `github.com/<org>/ukyc/services/api-gateway` — pending org/repo name decision (backlog S7). | Phase 0 (deferred) | Open assumption #1 |
| KI-3 | LICENSE file missing — pending license choice (backlog S6). | Phase 0 (deferred) | Open assumption #4 |
