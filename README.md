# Creduent JS/TS SDK

[![npm version](https://img.shields.io/npm/v/@idevsec/creduent.svg?color=blue)](https://www.npmjs.com/package/@idevsec/creduent)
[![License](https://img.shields.io/github/license/idevsec/creduent-js.svg)](https://github.com/idevsec/creduent-js/blob/main/LICENSE)
[![Node Compatibility](https://img.shields.io/node/v/@idevsec/creduent.svg)](https://nodejs.org/)
[![Downloads](https://img.shields.io/npm/dm/@idevsec/creduent.svg)](https://www.npmjs.com/package/@idevsec/creduent)

The official JavaScript/TypeScript SDK for the **[Creduent Protocol](https://idevsec.com/creduent)**, the open standard for cryptographic AI agent identity, Ed25519 signing, and attestation.

### What is Creduent?

**Creduent** is an open application-layer protocol for cryptographic identity and trust verification of autonomous AI agents, originally created by Kashish Kanojia and stewarded by IDevSec. The official JavaScript/TypeScript SDK is developed and maintained by IDevSec.

Performs fully **decentralized, local Ed25519 signature verification** using the Web Crypto API (`globalThis.crypto.subtle`). Zero runtime dependencies, as it works natively on Node.js 18+, Vercel Edge, Cloudflare Workers, Deno, and modern browsers.

> **Protocol**: [idevsec.com/creduent](https://idevsec.com/creduent) | **Docs**: [idevsec.com/creduent/docs](https://idevsec.com/creduent/docs) | **Registry**: [creduent.idevsec.com](https://creduent.idevsec.com)

---

## Key Features

- **Zero Runtime Dependencies**: No third-party cryptography libraries. Uses only the built-in Web Crypto API.
- **Edge-Compatible**: Runs anywhere `globalThis.crypto.subtle` is available, including Vercel Edge, Cloudflare Workers, Deno, and Node.js 18+.
- **Decentralized Verification**: Validates Ed25519 signatures locally. No registry trust required for `verify()`.
- **Path Traversal Mitigation**: Pre-resolution security guards in `resolveTarget()` rejecting directory traversal URI sequences (`../`, `..\`).
- **Owner Metadata Scheme Validation**: Hardened `identity.owner` validation strictly enforcing `mailto:` or `https://` schemes.
- **Client-Side DNSSEC Verification**: Exported `verifyDnssec()` DoH helper appending `dnssec_verified?: boolean` property to `VerifyResult`.
- **Dynamic Cache TTL Tuning**: Automatically parses HTTP `Cache-Control: max-age=N` headers to dynamically optimize local resolution cache TTLs.
- **RFC 8785 JCS Canonicalization**: Native TypeScript implementation for deterministic JSON serialization before signing.
- **Dual CJS & ESM Support**: Ships with full ESM and CommonJS exports alongside built-in TypeScript declarations.
- **Registry Operations**: Built-in support for webhook management, attestation renewals, and authenticated capability discovery.
- **Provenance & Reversibility Guard**: Fail-closed `ProvenanceGuard` ensuring un-bound tool self-assertions resolve to `IRREVERSIBLE` (OWASP AISVS v1.0 C9.2.3 canonicalization).
- **Ledger Chain Verification**: Independent `LedgerChainVerifier` querying `/ledger/chain/{chainId}` to prevent self-referential payload truncation during reduction.
- **Agent Framework Integrations**: First-class adapters for Vercel AI SDK, LangGraph JS, LangChain JS, and LlamaIndex TS.
- **Identity-Based Rate Limiting (IBRL)**: Express and Hono middleware for identity throttling (`IdentityRateLimiter`) per cryptographically verified `agent_id`.
- **Cryptographic Delegation & PoP Verification (CREDUENT-007)**: Issue attenuated Creduent Delegation Tokens (`signDelegation`), verify multi-hop delegation chains (`verifyDelegationChain`), and bind Proof-of-Possession (`signPopHeader`, `verifyPopHeader`) to neutralize token replay.
- **Code-Execution Sandbox Guard (`evaluateSandboxCall`)**: Host-side enforcement for sandboxed code execution combining `verify`, optional `verifyDelegationChain`, `assertSafeTargetUrl` SSRF checks, `evaluateAdmission` gating, and host-signed `PoP` headers (`examples/sandbox_guard.mjs`).
- **Cross-Registry Root-and-Node Trust & Federated Attestation (`CREDUENT-005`)**: Verify 2-hop `Root -> Node -> Agent` attestation chains (`verifyFederatedAttestation`), fetch `/.well-known/creduent-registry.json` metadata (`fetchRegistryMetadata`), and sign/verify third-party endorsements (`signThirdPartyAttestation`, `verifyThirdPartyAttestation`).
- **StatusList Bitstring Revocation (`CREDUENT-010`)**: Encode and check compressed `gzip+base64url` revocation bitvectors (`encodeStatusList`, `checkStatusList`) in $O(1)$ edge time using Web Streams.
- **W3C VC v2.0 Export & Verification (`CREDUENT-011`)**: Export attestations and endorsements as W3C Verifiable Credentials v2.0 (`exportVerifiableCredential`) and verify `eddsa-jcs-2022` proofs (`verifyVerifiableCredential`).
- **Least-Disclosure Capability Discovery (`CREDUENT-012`)**: Query `GET /agents?capability=...` via `discoverAgents()` with minimal projection, SSRF guards, and PoP headers for `fleet` visibility.
- **Ephemeral Subagent Pointers (`CREDUENT-013`)**: Mint, verify, and resolve short-lived (`<= 3600s`) CDT-bound `#ephemeral:<nonce>` pointers anchored to DNSSEC-verified parent keys (`createEphemeralPointer`, `verifyEphemeralPointer`, `resolveEphemeralPointer`).
- **Interoperable Agent Metadata Exporter**: Project manifests and attestations to NANDA `AgentFacts`, OASF, and W3C VC v2.0 (`exportAgentFacts`).

---

## Installation

```bash
npm install @idevsec/creduent
```

---

## Quickstart

### Verify an Agent (Decentralized)

The primary use case is to fetch an agent document and validate its Ed25519 signature locally:

```typescript
import { verify } from "@idevsec/creduent";

const result = await verify("creduent://idevsec/steward");

if (result.valid) {
    console.log("Agent ID:", result.agent_id);
    console.log("Owner:", result.document?.owner);
    console.log("Capabilities:", result.document?.capabilities);
} else {
    console.error("Verification failed:", result.reason);
}
```

### Verify from a Raw Document

If you already have the `creduent.json` (or legacy `agent.json`) document in memory:

```typescript
import { verify } from "@idevsec/creduent";
import type { AgentDocument } from "@idevsec/creduent";

const doc: AgentDocument = {/* your creduent.json object */};
const result = await verify(doc);

console.log(result.valid); // true | false
```

### Resolve a Target

Resolve a `creduent://` URI (IANA CRI Scheme Number 1045), a domain, or a direct HTTPS URL to its `creduent.json` (or legacy `agent.json`) document:

```typescript
import { resolveTarget } from "@idevsec/creduent";

// Resolves via registry: https://creduent.idevsec.com/attest/<uri>
const doc = await resolveTarget("creduent://idevsec/steward");

// Resolves via .well-known: https://example.com/.well-known/creduent.json
const doc2 = await resolveTarget("example.com");
```

### Register an Agent

```typescript
import { registerAgent } from "@idevsec/creduent";

const record = await registerAgent({
    agent_id: "creduent://myorg/mybot",
    domain: "myorg.com",
    agent_json_url: "https://myorg.com/.well-known/creduent.json",
    metadata: { env: "production" },
});

console.log("Registered:", record.agent_id);
```

### CommonJS

```javascript
const { verify } = require("@idevsec/creduent");

verify("creduent://idevsec/steward")
    .then((result) => {
        console.log(result.valid);
    })
    .catch(console.error);
```

### Framework Integrations

#### Vercel AI SDK

Integrate agent verification as a tool within the Vercel AI SDK:

```typescript
import { creduentVerifyToolDefinition } from "@idevsec/creduent";
import { tool } from "ai"; // Vercel AI SDK

export const creduentVerifyTool = tool({
    description: creduentVerifyToolDefinition.description,
    parameters: creduentVerifyToolDefinition.parameters,
    execute: creduentVerifyToolDefinition.execute,
});
```

#### LangGraph JS

Ensure agent-to-agent interactions are secure using the LangGraph node middleware:

```typescript
import { verifyAgentNode } from "@idevsec/creduent";
import { StateGraph } from "@langchain/langgraph";

interface State {
    agentUri?: string;
    verificationResult?: any;
}

const workflow = new StateGraph<State>({
    channels: {
        agentUri: null,
        verificationResult: null,
    },
}).addNode("verify", (state) => verifyAgentNode(state, { strict: true }));
```

#### LangChain JS

```typescript
import { verifyCreduentAgent } from "@idevsec/creduent";

const result = await verifyCreduentAgent("creduent://idevsec/steward", { strict: true });
console.log("Verified:", result.verified);
```

#### LlamaIndex TS

```typescript
import { verifyLlamaIndexAgent } from "@idevsec/creduent";

const result = await verifyLlamaIndexAgent("creduent://idevsec/steward");
console.log("LlamaIndex Verified:", result.verified);
```

---

## How Verification Works

`verify()` performs a 4-step cryptographic check locally:

1. **Resolve**: Fetches the `creduent.json` document (with legacy `agent.json` fallback) from the registry or `.well-known` endpoint.
2. **Schema check**: Validates required fields (`version`, `agent_id`, `capabilities`, `signature`).
3. **Canonicalize**: Removes the `signature` field and applies RFC 8785 JCS serialization.
4. **Verify**: Validates the Ed25519 signature against all declared active public keys using `globalThis.crypto.subtle`.

If any active key produces a valid signature, the result is `valid: true`. The registry does not need to be live for step 4 to succeed.

---

## API Reference

### `computeNextKeyHash(nextPublicKey)`

Computes a `sha256:<64-hex>` pre-rotation commitment for an `ed25519:<base64>` public key.

### `verifyKeyRotation(previousDoc, rotatedDoc)`

Verifies that `rotatedDoc` passes cryptographic verification and that at least one active public key in `rotatedDoc` matches the pre-committed `next_key_hash` in `previousDoc`.

### `computeToolSchemaHash(tools)`

Computes a deterministic `sha256:<64-hex>` hash over RFC 8785 JCS canonicalized tool definitions.

### `verifyToolSchemaPin(doc, observedTools)`

Verifies observed MCP/agent tool definitions against the pinned `tool_schema_hash` in a signed manifest (`MCP03` rug-pull protection).

### `evaluateAdmission(request)`

Deterministic single-call Policy Enforcement Point returning `"allow"`, `"require_approval"`, or `"deny"` across identity, DNSSEC, tool-schema pinning, CDT delegation, and `ProvenanceGuard` reversibility.

---

### `verify(target)`

Performs full cryptographic verification of an agent document.

- **Parameters**:
    - `target` (`string | AgentDocument`): A `creduent://` URI, domain, HTTPS URL, or a pre-fetched document object.
- **Returns**: `Promise<VerifyResult>`

---

### `resolveTarget(target)`

Resolves a target string to an `AgentDocument` without verifying the signature.

- **Parameters**:
    - `target` (`string`): `creduent://` URI, domain, or HTTPS URL.
- **Returns**: `Promise<AgentDocument>`

Set the `CREDUENT_REGISTRY_URL` environment variable to override the default registry (`https://creduent.idevsec.com`).

> **CI & Supply-Chain Security:** Contributions require DCO sign-off (`git commit -s`, enforced via `.github/workflows/dco.yml`), and releases are published to npm via credential-free GitHub OIDC Trusted Publishing with Sigstore provenance (`.github/workflows/release.yml`).

---

### `resolveAgent(uri, options)`

Resolves the complete registry attestation record for the given agent URI.

- **Parameters**:
    - `uri` (`string`): The canonical `creduent://` URI.
    - `options` (`ClientOptions`, optional): Configuration options.
- **Returns**: `Promise<AgentRecord>`

---

### `registerAgent(payload, options)`

Registers an AI agent's identity with the Creduent registry.

- **Parameters**:
    - `payload` (`RegisterPayload`): `agent_id`, `domain`, `agent_json_url`, optional `metadata`.
    - `options` (`ClientOptions`, optional): Configuration options.
- **Returns**: `Promise<AgentRecord>`

---

### `verifyAgent(uri, options)`

Checks whether an agent's attestation status is active and valid (`verified` or `trusted`). Cleanly returns `false` on HTTP 404 and HTTP 410 (revoked) instead of throwing, allowing hosts to fail-closed gracefully.

- **Parameters**:
    - `uri` (`string`): The canonical `creduent://` URI.
    - `options` (`ClientOptions`, optional)
- **Returns**: `Promise<boolean>`

---

### `renewAgent(payload, options)`

Renews an agent's cryptographic registry attestation.

- **Parameters**:
    - `payload` (`RenewPayload`): Contains `agent_id`, `new_expires_at`, and signature.
    - `options` (`ClientOptions`, optional)
- **Returns**: `Promise<RenewResult>`

---

### `registerWebhook(payload, options)`

Registers a webhook URL for status change notifications.

- **Parameters**:
    - `payload` (`WebhookPayload`): Contains `agent_id`, `webhook_url`, and signature.
    - `options` (`ClientOptions`, optional)
- **Returns**: `Promise<WebhookResult>`

---

### `queryWebhook(agentId, options)`

Retrieves the currently registered webhook URL for the specified agent.

- **Parameters**:
    - `agentId` (`string`): The agent URI.
    - `options` (`ClientOptions`, optional)
- **Returns**: `Promise<WebhookResult>`

---

### `createExpressIBRLMiddleware(limiter?)`

Creates Express middleware for Identity-Based Rate Limiting (IBRL).

```typescript
import express from "express";
import { createExpressIBRLMiddleware } from "@idevsec/creduent";

const app = express();
app.use(createExpressIBRLMiddleware());
```

---

### Delegation & Proof-of-Possession (CREDUENT-007)

Issue attenuated Creduent Delegation Tokens (CDTs) and verify multi-hop delegation chains with Proof-of-Possession (PoP):

```typescript
import { signDelegation, verifyDelegationChain, signPopHeader } from "@idevsec/creduent";

// 1. Delegator issues a CDT to a child agent
const cdt = signDelegation({
    delegatorPrivateKeyPem: parentPem,
    delegatorUri: "creduent://corp/orchestrator",
    delegateUri: "creduent://corp/child",
    delegatePublicKey: "ed25519:<child_pubkey>",
    constraints: {
        allowed_capabilities: ["scan", "query"],
        max_reversibility: "reversible",
        allowed_tools: ["search_api"]
    },
    ttlSeconds: 1800,
});

// 2. Delegate creates short-lived Proof-of-Possession signature for downstream HTTP request
const { popSignature, timestamp } = signPopHeader({
    delegatePrivateKeyPem: childPem,
    httpMethod: "POST",
    uriPath: "/api/tools/search",
    tokenId: cdt.token_id as string,
});

// 3. Gateway verifies delegation chain, constraint narrowing, and PoP key binding
const result = await verifyDelegationChain({
    cdtChain: [cdt],
    targetAction: "search_api",
    requiredCapability: "scan",
    popSignature,
    popTimestamp: timestamp,
    httpMethod: "POST",
    uriPath: "/api/tools/search",
    trustedPublicKeys: { "creduent://corp/orchestrator": "ed25519:<parent_pubkey>" },
});

console.log("Delegation verified:", result.valid);
```

---

### Code-Execution Sandbox Guard (`evaluateSandboxCall`)

Enforce host-side Creduent verification, SSRF target URL checks, admission gating, and Proof-of-Possession (`PoP`) header minting around sandboxed code execution (`examples/sandbox_guard.mjs`):

```typescript
import { evaluateSandboxCall } from "@idevsec/creduent";

const guard = await evaluateSandboxCall({
    agentDoc,
    targetUrl: "https://api.example.com/v1/search",
    toolName: "search_docs",
    expectedAgentId: "creduent://example.com/bot",
    reversibilityClass: "read_only",
    observedTools: tools,
    isRegistryBound: true,
    hostPrivateKeyPem: privateKeyPem,
    httpMethod: "POST",
    tokenId: "sandbox-call-1",
});
console.log("Allowed:", guard.allowed, "Decision:", guard.decision);
```

---

### `discoverAgent(targetUri, myAgentId, privateKeyPem, options)`

Performs authenticated capability discovery by querying the target agent's `/discover` endpoint with challenge-response validation.

- **Parameters**:
    - `targetUri` (`string`): Target agent URI.
    - `myAgentId` (`string`, optional): Your agent URI.
    - `privateKeyPem` (`string`, optional): Your private key PEM.
    - `options` (`ClientOptions`, optional)
- **Returns**: `Promise<DiscoveryResult>`

> **Security**: Authenticated discovery only contacts endpoints using `https:`. If the agent document's endpoint field uses any other scheme, the function returns `authenticated: false` with an error instead of making the request. This prevents SSRF in Node.js server-side deployments.

---

### `signPayload(payload, privateKeyPem)`

Utility to sign an arbitrary JSON payload using JCS canonicalization + Ed25519.

- **Parameters**:
    - `payload` (`any`): The payload to sign.
    - `privateKeyPem` (`string`): Private key in PEM format.
- **Returns**: `string` (Base64-encoded signature)

---

### `canonicalize(obj)`

Deterministic RFC 8785 JSON Canonicalization Scheme (JCS) serialization.

- **Returns**: `string`

```typescript
import { canonicalize } from "@idevsec/creduent";

const canonical = canonicalize({ b: 2, a: 1 });
// => '{"a":1,"b":2}'
```

---

### `verifySignature(publicKey, signature, data)`

Low-level Ed25519 signature verification using the Web Crypto API.

```typescript
import { verifySignature } from "@idevsec/creduent";

const valid = await verifySignature(
    "ed25519:V43yNaTrpqQj9YJnjYVL2HdOrqUDcnflhzNGuHTaFD8=",
    "<base64-signature>",
    "<canonical-json-string>"
);
```

---

### `agentToDid(agentUri, scheme?)`

Converts an `creduent://` URI into a standard Decentralized Identifier string (`did:creduent` or `did:web`).

- **Parameters**:
    - `agentUri` (`string`): The canonical `creduent://` URI.
    - `scheme` (`"creduent" | "web"`, optional): Target DID scheme. Defaults to `"creduent"`.
- **Returns**: `string`

---

### `didToAgent(didUri)`

Converts a `did:creduent` or `did:web` identifier string back to an `creduent://` URI.

- **Parameters**:
    - `didUri` (`string`): The DID identifier.
- **Returns**: `string`

---

### `agentToDidDocument(doc, scheme?)`

Generates a standard W3C DID Document (JSON-LD compliant) from an `AgentDocument`.

- **Parameters**:
    - `doc` (`AgentDocument`): The agent document object.
    - `scheme` (`"creduent" | "web"`, optional): Target DID scheme. Defaults to `"creduent"`.
- **Returns**: `any` (W3C DID Document object)

---

## Types

```typescript
interface AgentDocument {
    version: string;
    agent_id?: string;
    owner?: string;
    public_key?: string;
    keys?: KeyRecord[];
    endpoint?: string;
    capabilities?: string[];
    issued_at?: string;
    signature?: string;

    // v2.0 decoupled fields
    identity?: {
        agent_id: string;
        owner: string;
        keys: KeyRecord[];
        endpoint: string;
        delegated_from?: string;
    };
    policy?: {
        capabilities: string[];
    };

    [key: string]: any;
}

interface KeyRecord {
    public_key: string;
    status: "active" | "revoked";
    expires_at?: string;
    revoked_at?: string;
}

interface VerifyResult {
    valid: boolean;
    agent_id?: string;
    reason?: string;
    document?: AgentDocument;
}

interface RegisterPayload {
    agent_id: string;
    domain: string;
    agent_json_url: string;
    metadata?: Record<string, string>;
}

interface ClientOptions {
    baseUrl?: string;
    headers?: Record<string, string>;
}

interface RenewPayload {
    agent_id: string;
    new_expires_at: string;
    signature: string;
}

interface RenewResult {
    agent_id: string;
    issuer: string;
    level: "verified" | "trusted" | "unverified" | "revoked";
    domain: string;
    public_key: string;
    registered_at: string;
    issued_at: string;
    expires_at: string;
}

interface WebhookPayload {
    agent_id: string;
    webhook_url: string;
    signature: string;
}

interface WebhookResult {
    agent_id: string;
    webhook_url: string;
}

interface DiscoveryResult {
    target_agent_id: string;
    endpoint?: string;
    capabilities?: string[];
    authenticated: boolean;
    error?: string;
}
```

---

## Environment Variables

| Variable                | Default                        | Description                                               |
| :---------------------- | :----------------------------- | :-------------------------------------------------------- |
| `CREDUENT_REGISTRY_URL` | `https://creduent.idevsec.com` | Override the registry used for `creduent://` URI resolution. |

---

## Protocol Specification

- **Protocol overview**: [idevsec.com/creduent](https://idevsec.com/creduent)
- **Technical reference**: [idevsec.com/creduent/docs](https://idevsec.com/creduent/docs)
- **CLI**: [github.com/idevsec/creduent-cli](https://github.com/idevsec/creduent-cli)
- **Standards documents**: [github.com/idevsec/creduent](https://github.com/idevsec/creduent) (CREDUENT-001 through CREDUENT-008)

---

## License

Licensed under the **[Apache License 2.0](LICENSE)**. See the [LICENSE](LICENSE) file for the full legal text.
