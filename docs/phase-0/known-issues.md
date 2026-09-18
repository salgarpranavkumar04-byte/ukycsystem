# uKYC — Phase 0: Known Issues

| # | Description | Phase to resolve | Blocked by |
|---|---|---|---|
| KI-1 | ~~`SECRETS_PATH` config field is accepted but unused~~ — **resolved for development in Phase 1A.** `crypto/keyprovider` reads the local keyring from it, and setting it is what enables the onboarding API and the gateway's background work. Phase 2 replaces the local keyring with OpenBao; the field stays. | Phase 2 (custody), development use closed in Phase 1A | — |
| KI-2 | Go module path uses `ukyc/services/api-gateway` (local) instead of `github.com/<org>/ukyc/services/api-gateway` — pending org/repo name decision (backlog S7). | Phase 0 (deferred) | Open assumption #1 |
| KI-3 | LICENSE file missing — pending license choice (backlog S6). | Phase 0 (deferred) | Open assumption #4 |
