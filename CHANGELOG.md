# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),

## [2.9.0] - 2026-12-18

### Added
- **Two-Tier Delegation Grants & Two-Issuer Authority (`CREDUENT-007` §12)**: Added `issueConsentGrant()`, `evaluateEffectiveAuthority()`, `verifyTwoTierDelegation()`, `ConsentGrant`, and `TwoTierDelegationResult` in `src/delegation.ts`.
- **In-Process Policy Enforcement (`CREDUENT-014`)**: Added `AgentPolicyObject`, `PolicyRule`, `PolicyContext`, `PolicyDecision`, and `evaluatePolicy()` in `src/policy.ts`.
- **Wire-Level HTTP Message Signatures (`CREDUENT-015`)**: Added `signHttpRequest()`, `verifyHttpRequest()`, `computeContentDigest()`, and `HttpSignatureResult` in `src/http_signatures.ts` with mandatory anti-replay nonce enforcement when `seenNonces` is enabled.
- **RFC 8693 OAuth 2.0 Token Exchange & CIMD (`CREDUENT-016`)**: Added `buildTokenExchangeRequest()`, `issueEnterpriseJwt()`, `verifyEnterpriseJwt()`, and `exportCimdMetadata()` in `src/oauth_bridge.ts`.
- **Zero-Trust Gateway, Cloudflare Workers & MCP Marketplace**: Added `verifyGatewayRequest()` and `createCloudflareWorkerHandler()` in `src/integrations/gateway.ts`, plus `verifyMcpMarketplaceServer()` and `buildMcpMarketplaceMetadata()` in `src/integrations/mcp_marketplace.ts`.

## [2.8.0] - 2026-12-08

### Added
- **Least-Disclosure Capability Discovery (`CREDUENT-012`)**: Added `discoverAgents()`, `LeastDisclosureAgent`, `DiscoverAgentsOptions`, and `CapabilityDiscoveryResult` in `src/discovery.ts` (`test/discovery.test.mjs`).
- **Ephemeral Subagent Pointers (`CREDUENT-013`)**: Added `createEphemeralPointer()`, `verifyEphemeralPointer()`, `resolveEphemeralPointer()`, and `MAX_EPHEMERAL_TTL_SECONDS` in `src/ephemeral.ts` with `CREDUENT-007` CDT binding and DNSSEC enforcement (`test/ephemeral.test.mjs`).
- **Interoperable Agent Metadata Exporter**: Added `exportAgentFacts()` in `src/facts.ts` supporting NANDA `AgentFacts`, OASF, and W3C VC v2.0 (`test/facts.test.mjs`).

## [2.7.0] - 2026-12-08

### Added
- **Cross-Registry Root-and-Node Trust & Federated Attestation (`CREDUENT-005`)**: Added `src/federation.ts` (`verifyFederatedAttestation`, `fetchRegistryMetadata`, `signThirdPartyAttestation`, `verifyThirdPartyAttestation`, `FederatedVerifyOptions`, `FederatedVerifyResult`, `RegistryMetadata`, `ThirdPartyAttestation`, `ThirdPartyAttestationResult`) for 2-hop Root -> Node -> Agent verification, Explicit Allowlist fallback, and third-party endorsements, with tests in `test/federation.test.mjs`.
- **StatusList Bitstring Revocation (`CREDUENT-010`)**: Added `src/statuslist.ts` (`encodeStatusList`, `checkStatusList`, `StatusListDocument`, `StatusListCheckOptions`, `StatusListResult`) for constant-time $O(1)$ edge revocation checks (`test/statuslist.test.mjs`).
- **W3C VC v2.0 Export & Verification (`CREDUENT-011`)**: Added `src/vc.ts` (`exportVerifiableCredential`, `verifyVerifiableCredential`, `VcVerifyResult`, `W3C_VC_V2_CONTEXT`) with `eddsa-jcs-2022` proof support (`test/vc.test.mjs`).

## [2.6.0] - 2026-12-07

### Added
- **Code-Execution Sandbox Guard (`src/sandbox.ts`)**: Added `evaluateSandboxCall`, `SandboxCallRequest`, and `SandboxCallResult`, and exported `assertSafeTargetUrl` from `src/verify.ts` to unify host-side `verify`, optional `verifyDelegationChain`, SSRF checks, `evaluateAdmission` gating, and host-signed `PoP` headers for sandboxed code execution.
- **Runnable Sandbox Example (`examples/sandbox_guard.mjs`)**: Demonstrates host-side enforcement for `read_only` and `irreversible` tool calls.

## [2.5.0] - 2026-12-06

### Added
- **Pre-Rotation Key Commitment (`next_key_hash`)**: Added `computeNextKeyHash(nextPublicKey)` in `src/crypto.ts`, `next_key_hash` format validation (`^sha256:[a-f0-9]{64}$`) and `verifyKeyRotation(previousDoc, rotatedDoc)` in `src/verify.ts`, plus unit tests in `test/test.mjs`.
- **Tool-Schema Hash Pinning (`tool_schema_hash`)**: Added `computeToolSchemaHash(tools)` in `src/crypto.ts`, `tool_schema_hash` validation and `verifyToolSchemaPin(doc, observedTools)` in `src/verify.ts` for `MCP03` rug-pull protection.
- **Deterministic Admission Gate (`evaluateAdmission`)**: Added `src/admission.ts` (`evaluateAdmission(req)`) returning `allow`, `require_approval`, or `deny` across identity, DNSSEC, tool-schema pinning, CDT delegation, and `ProvenanceGuard` reversibility.
- **Fail-Closed Key Expiry (`expires_at`)**: Enforced `keys[].expires_at` checks in `src/verify.ts` (rejecting expired or malformed key expiry timestamps, matching `creduent-python` parity).
- **Cross-Namespace Spoofing & SSRF Hardening**: Added `assertSafeTargetUrl` (blocking private/link-local IPs and redirects), `Cache-Control: no-cache`/`no-store` consistency, and `Cross-Namespace Spoofing Detected` checks in `src/verify.ts` (matching `creduent-python` parity).
- **OIDC Trusted Publishing & Sigstore Provenance (`release.yml`)**: Added GitHub Actions workflow `.github/workflows/release.yml` to publish `@idevsec/creduent` to npm with `--provenance` via OIDC on `v*` tags.
- **Automated DCO Enforcement (`dco.yml`)**: Added `.github/workflows/dco.yml` to verify `Signed-off-by` trailers on all `main` pushes and pull requests.

### Changed
- **Documentation**: Updated `README.md` to reference `creduent.json` (with legacy `agent.json` fallback), the IANA-registered `creduent://` URI scheme (CRI Scheme Number 1045), and CI/supply-chain workflows.

## [2.4.1] - 2026-11-28

### Added
- **Official MCP Registry Ownership Metadata**: Added `"mcpName": "io.github.idevsec/creduent"` to `package.json` for Model Context Protocol Registry package verification.

## [2.4.0] - 2026-11-28

### Changed
- **IANA `creduent://` URI Migration**: Updated `src/client.ts`, `src/verify.ts`, `src/did.ts`, `src/delegation.ts`, and framework integrations to use `creduent://` and `/.well-known/creduent.json` as the primary canonical URI scheme and discovery path while preserving backward compatibility for legacy `agent://` URIs and `/.well-known/agent.json` endpoints (with HTTP 404 fallback).

## [2.3.0] - 2026-11-10

### Added
- **Cryptographic Delegation & PoP Verification (CREDUENT-007)**: Added `src/delegation.ts` implementing `signDelegation`, recursive `verifyDelegationChain`, and Proof-of-Possession header helpers (`signPopHeader`, `verifyPopHeader`). Validates attenuated capabilities, reversibility ceilings, clock skew limits, and max chain depth ($\le 8$).

## [2.2.1] - 2026-09-15

### Added
- **Path Traversal Guard**: Added path traversal validation in `src/verify.ts` (`resolveTarget`), rejecting relative directory escaping (`../`, `..\`).
- **Owner Scheme Validation**: Hardened `verifyAgent` in `src/verify.ts` to strictly validate `identity.owner` against `mailto:` or `https://` schemes.
- **DNSSEC Verification Helper**: Added `verifyDnssec()` helper function in `src/verify.ts` and added optional `dnssec_verified?: boolean` property to `VerifyResult` in `src/types.ts`.
- **Dynamic Cache TTL Tuning**: Enhanced in-memory cache to parse `Cache-Control: max-age=...` headers from HTTP responses and adjust cache expiration dynamically.

## [2.1.2] - 2026-09-10

### Added
- **Identity-Based Rate Limiting (IBRL / CREDUENT-008)**: Added `IdentityRateLimiter` and `createExpressIBRLMiddleware` in `src/ibrl.ts` for Express/Node.js. Enforces identity-level throttling and emits standard headers (`X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, `Retry-After`).
- **DID Interoperability (`did:creduent`)**: Added W3C DID Document conversion and resolution helpers (`toDidDocument`, `fromDidUri`) mapping `agent://` URIs bidirectionally to `did:creduent` identifiers.
- **Delegation Token (CDT / CREDUENT-007)**: Added cryptographic delegation primitives `signDelegationToken` and `verifyDelegationChain` for multi-agent delegation chains, constraint attenuation, and intent binding.

## [2.1.1-hotfix] - 2026-08-06

### Added
- **ProvenanceGuard**: Added `ProvenanceGuard` in `src/provenance.ts` enforcing adapter boundary validation. Un-bound tool self-assertions default fail-closed to `IRREVERSIBLE` unless bound by a trusted Creduent policy or registry.
- **LedgerChainVerifier**: Added `LedgerChainVerifier` in `src/ledger.ts` querying independent Ledger API (`/ledger/chain/{chainId}`) step counts to prevent self-referential payload truncation during reduction.
- **AISVS C9.2.3 Vocabulary Normalization**: Added canonicalization mapping for OWASP AISVS v1.0 reversibility classes (`read_only`, `reversible`, `external_reversible`, `irreversible`).

## [2.1.0] - 2026-07-31

### Added
- **Framework Integrations**: Added native JS/TS Creduent verification adapters for **LangChain JS/TS** (`verifyCreduentAgent` in `src/integrations/langchain.ts`) and **LlamaIndex TS** (`verifyLlamaIndexAgent` in `src/integrations/llamaindex.ts`).
- **Complete Framework Ecosystem**: Expanded JS/TS framework adapters to cover Vercel AI SDK, LangGraph JS, LangChain JS, and LlamaIndex TS.

## [2.0.8] - 2026-07-21

### Added
- **HMAC Webhook Verification**: Added `verifyWebhookSignature(secret, signatureHex, timestamp, payload)` function to `src/crypto.ts` (exported from the package root). Uses standard Web Crypto APIs for timing-safe signature verification.
- **Contributing Guidelines**: Added Project Roadmap & Wanted Features hotspots section to `CONTRIBUTING.md`.

## [2.0.7] - 2026-07-10

### Security
- **SSRF Guard in `discoverAgent()`**: Added HTTPS-only scheme validation before the outbound `fetch()` call in `discoverAgent()`. If the endpoint URL from an agent document uses any scheme other than `https:` (e.g. `http:`, `file:`), the function now returns an unauthenticated result with a clear error message instead of making the request. Prevents SSRF in Node.js server-side environments where a malicious agent document could point the endpoint field at an internal service or metadata API.

## [2.0.6] - 2026-07-09

### Changed
- **Authorship Alignment**: Updated SDK readme to reflect that the Creduent Protocol was originally created by Kashish Kanojia and is stewarded by IDevSec.

## [2.0.5] - 2026-07-05

### Changed

- **Documentation & Tests:** Replaced the legacy test agent (`agent://creduent/reconbot`) with the official standard agent (`agent://idevsec/steward`) across all code snippets, examples, and CLI help text to ensure consistency with production environments.
- **CLI References:** Purged internal testing stubs from CLI usage output.

## [2.0.4] - 2026-07-04

### Fixed

- **NPM Lockfile Registry Resolvers:** Replaced relative local directory links (`../../creduent-cli`) in `package-lock.json` with direct public registry pointers.
- **Removed Self-Dependency:** Cleaned up `package.json` dependencies by removing the package's self-import entry (`@idevsec/creduent`) which was causing circular resolution conflicts.
- **TypeScript 6 Compatibility:** Configured explicit `"types": ["node"]` compiler definitions in `tsconfig.json` to resolve Node.js glob import warnings.
- **Workflow Build Steps:** Enabled `--legacy-peer-deps` to bypass strict local package locks in CI runners, and removed execution of the missing `npm run test` script.

### Added

- **Community Standards & Styling:** Integrated `CODE_OF_CONDUCT.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.editorconfig`, `.prettierrc`, and `.pre-commit-config.yaml`.
- **CI Workflows:** Added automated Prettier styling checks and publication actions.

## [2.0.3] - 2026-06-29

### Changed

- Maintenance update bump.

## [2.0.2] - 2026-06-27

### Changed

- **Unified Domain Name Migration:** Standardized default registry URL on `creduent.idevsec.com` across all SDK methods, default arguments, and environment configurations.

## [2.0.1] - 2026-06-27

### Changed

- **Single Licensing Alignment:** Transitioned package metadata to sole coverage under the Apache License 2.0.

## [2.0.0] - 2026-06-23

### Added

- **v2.0 Schema Split Support**: Added dynamic parsing and version-gating for the v2.0 schema structure separating `identity`, `policy`, and `signature` blocks.
- **DNS Recovery Override Endpoint Support**: Updated client resolver to support recovery overrides.
- **Multisig Quorum Authorization Support**: Implemented threshold signature verification client support.
- **Expiry Enforcements**: Synced verification pipeline to handle the shortened 30-day attestation windows.

### Fixed

- **HTTP 410 Revoked Response Handling**: Fixed `verifyAgent` to cleanly catch HTTP 410 (revoked) registry status codes and return `false` instead of throwing a raw `CreduentError` (preventing integrators from crashing).

## [0.1.3] - 2026-06-13

### Changed

- Migrated default registry URL from `api.idevsec.com` to `creduent.idevsec.com`.

## [0.1.2] - 2026-06-08

### Changed

- Standardized git ignores.
- Re-packaged distribution package.

## [0.1.1] - 2026-06-02

### Fixed

- Fixed quickstart and API parameter documentation in `README.md` for `registerAgent`, replacing the incorrect `public_key` field with the required `agent_json_url`.

## [0.1.0] - 2026-06-02

### Added

- Initial release: Core agent resolution (`resolveAgent`), status verification (`verifyAgent`), and registry registration (`registerAgent`) methods.
- Built-in TypeScript type definitions.
- CommonJS & ESM dual builds support.
