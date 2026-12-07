import { canonicalize, verifySignature } from "./crypto.js";
import { assertSafeTargetUrl } from "./verify.js";

export const DEFAULT_ROOT_REGISTRY_ID = "creduent://creduent/registry";

export interface RootNodeAttestation {
    version?: string;
    registry_id: string;
    issuer: string;
    role?: string;
    level?: string;
    public_key: string;
    endpoint?: string;
    namespaces?: string[];
    issued_at?: string;
    expires_at: string;
    signature: string;
    [key: string]: unknown;
}

export interface RegistryMetadata {
    version: string;
    registry_id: string;
    name?: string;
    role: "root" | "node" | string;
    public_key: string;
    endpoint?: string;
    namespaces?: string[];
    root_endpoint?: string;
    root_attestation?: RootNodeAttestation;
    [key: string]: unknown;
}

export interface FederatedVerifyOptions {
    agentAttestation: Record<string, unknown>;
    nodeMetadata: RegistryMetadata;
    rootPublicKey?: string;
    expectedRootRegistryId?: string;
    trustedNodeKeys?: string[];
}

export interface FederatedVerifyResult {
    valid: boolean;
    agent_id: string;
    issuer: string;
    role: string;
    trust_mode: string;
    reason: string;
}

function parseIsoUtcMs(ts: unknown): number | null {
    if (typeof ts !== "string" || !ts.trim()) return null;
    const ms = Date.parse(ts.trim());
    return Number.isFinite(ms) ? ms : null;
}

async function verifyJcsEd25519(payload: Record<string, unknown>, publicKey: string): Promise<boolean> {
    if (!publicKey.startsWith("ed25519:")) return false;
    const rawSig = payload.signature;
    if (typeof rawSig !== "string" || !rawSig) return false;
    const sigB64 = rawSig.startsWith("ed25519:") ? rawSig.slice("ed25519:".length) : rawSig;
    const body: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(payload)) {
        if (k !== "signature") body[k] = v;
    }
    return verifySignature(publicKey, sigB64, canonicalize(body));
}

function extractAgentNamespace(agentId: string): string {
    const match = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/.exec(agentId.trim());
    return match ? match[1].toLowerCase() : "";
}

/**
 * Verifies a CREDUENT-005 2-hop Parent-and-Child trust chain:
 * Root Registry -> Node Registry (root_attestation) -> Agent Attestation.
 */
export async function verifyFederatedAttestation(
    options: FederatedVerifyOptions
): Promise<FederatedVerifyResult> {
    const att = options.agentAttestation;
    const node = options.nodeMetadata;
    const agentId = String(att?.agent_id ?? "");
    const issuer = String(att?.issuer ?? "");
    const registryId = String(node?.registry_id ?? "");
    const role = String(node?.role ?? "").toLowerCase();
    const nodePubkey = String(node?.public_key ?? "");
    const expectedRoot = options.expectedRootRegistryId ?? DEFAULT_ROOT_REGISTRY_ID;
    const allowlist = new Set(options.trustedNodeKeys ?? []);

    const fail = (reason: string, trustMode = "rejected"): FederatedVerifyResult => ({
        valid: false,
        agent_id: agentId,
        issuer,
        role,
        trust_mode: trustMode,
        reason,
    });

    if (!agentId || !issuer || !registryId) {
        return fail("Missing agent_id, issuer, or registry_id");
    }
    if (issuer !== registryId) {
        return fail(`Issuer '${issuer}' does not match node registry_id '${registryId}'`);
    }
    if (!nodePubkey.startsWith("ed25519:")) {
        return fail("Node public_key must use 'ed25519:<base64>' format");
    }
    if (node.endpoint !== undefined) {
        try {
            assertSafeTargetUrl(String(node.endpoint), false);
        } catch (err) {
            return fail(err instanceof Error ? err.message : String(err));
        }
    }

    const nowMs = Date.now();
    let trustMode = "rejected";

    if (role === "root") {
        if (allowlist.has(nodePubkey)) {
            trustMode = "allowlist";
        } else if (options.rootPublicKey && nodePubkey === options.rootPublicKey) {
            trustMode = "root";
        } else {
            return fail("Root registry public_key does not match expected rootPublicKey");
        }
    } else if (role === "node") {
        if (allowlist.has(nodePubkey)) {
            trustMode = "allowlist";
        } else {
            if (!options.rootPublicKey) {
                return fail("rootPublicKey is required to verify a federated node");
            }
            const rootAtt = node.root_attestation;
            if (!rootAtt || typeof rootAtt !== "object") {
                return fail("Missing root_attestation on node metadata");
            }
            if (rootAtt.issuer !== expectedRoot) {
                return fail("root_attestation issuer does not match expected Root Registry");
            }
            if (rootAtt.registry_id !== registryId) {
                return fail("root_attestation registry_id mismatch");
            }
            if (rootAtt.public_key !== nodePubkey) {
                return fail("root_attestation public_key mismatch");
            }
            const rootExpMs = parseIsoUtcMs(rootAtt.expires_at);
            if (rootExpMs === null || rootExpMs <= nowMs) {
                return fail("root_attestation is expired or has invalid expires_at");
            }
            if (!(await verifyJcsEd25519(rootAtt as Record<string, unknown>, options.rootPublicKey))) {
                return fail("Invalid root_attestation signature");
            }
            if (Array.isArray(rootAtt.namespaces) && rootAtt.namespaces.length > 0) {
                const ns = extractAgentNamespace(agentId);
                const allowed = new Set(rootAtt.namespaces.map((n) => String(n).toLowerCase()));
                if (!allowed.has(ns)) {
                    return fail(`Agent namespace '${ns}' is not authorized by node namespaces`);
                }
            }
            trustMode = "federated_root";
        }
    } else {
        return fail(`Unsupported registry role '${role}'`);
    }

    const agentExpMs = parseIsoUtcMs(att.expires_at);
    if (agentExpMs === null || agentExpMs <= nowMs) {
        return fail("Agent attestation is expired or has invalid expires_at", trustMode);
    }

    if (!(await verifyJcsEd25519(att, nodePubkey))) {
        return fail("Invalid agent attestation signature", trustMode);
    }

    return {
        valid: true,
        agent_id: agentId,
        issuer,
        role,
        trust_mode: trustMode,
        reason: "ok",
    };
}

/**
 * Fetches `/.well-known/creduent-registry.json` after SSRF URL validation.
 */
export async function fetchRegistryMetadata(registryUrl: string): Promise<RegistryMetadata> {
    assertSafeTargetUrl(registryUrl, false);
    const safeUrl = registryUrl.replace(/\/+$/, "");
    const res = await fetch(`${safeUrl}/.well-known/creduent-registry.json`, {
        headers: { Accept: "application/json" },
    });
    if (!res.ok) {
        throw new Error(`Failed to fetch registry metadata: HTTP ${res.status}`);
    }
    return (await res.json()) as RegistryMetadata;
}

export interface ThirdPartyAttestation {
    version: string;
    agent_id: string;
    attester_id: string;
    attester_public_key: string;
    claim_type: string;
    claims: Record<string, unknown>;
    evidence_url?: string;
    issued_at: string;
    expires_at: string;
    signature: string;
    [key: string]: unknown;
}

export interface SignThirdPartyAttestationOptions {
    agentId: string;
    attesterId: string;
    attesterPrivateKeyPem: string;
    attesterPublicKey?: string;
    claimType: string;
    claims: Record<string, unknown>;
    evidenceUrl?: string;
    ttlDays?: number;
}

export interface VerifyThirdPartyAttestationOptions {
    endorsement: Record<string, unknown>;
    expectedAgentId?: string;
    requiredClaimType?: string;
    trustedAttesterKeys?: string[];
}

export interface ThirdPartyAttestationResult {
    valid: boolean;
    agent_id: string;
    attester_id: string;
    claim_type: string;
    reason: string;
}

/**
 * Signs a CREDUENT-005 third-party endorsement bound to an agent_id.
 */
export async function signThirdPartyAttestation(
    options: SignThirdPartyAttestationOptions
): Promise<ThirdPartyAttestation> {
    if (options.evidenceUrl) {
        assertSafeTargetUrl(options.evidenceUrl, false);
    }

    const pemClean = options.attesterPrivateKeyPem
        .replace(/-----BEGIN PRIVATE KEY-----/g, "")
        .replace(/-----END PRIVATE KEY-----/g, "")
        .replace(/\s+/g, "");
    const pkcs8Bytes = Uint8Array.from(atob(pemClean), (c) => c.charCodeAt(0));
    const privKey = await globalThis.crypto.subtle.importKey(
        "pkcs8",
        pkcs8Bytes,
        { name: "Ed25519" },
        true,
        ["sign"]
    );

    let attesterPub = options.attesterPublicKey;
    if (!attesterPub) {
        // Derive raw Ed25519 public key from PKCS#8 if not supplied
        const jwk = await globalThis.crypto.subtle.exportKey("jwk", privKey);
        if (!jwk.x) {
            throw new Error("Could not derive Ed25519 public key from private key");
        }
        const b64 = jwk.x.replace(/-/g, "+").replace(/_/g, "/") + "==".slice(0, (4 - (jwk.x.length % 4)) % 4);
        attesterPub = `ed25519:${b64}`;
    }

    const now = new Date();
    const ttlDays = options.ttlDays ?? 90;
    const expires = new Date(now.getTime() + ttlDays * 86_400_000);

    const payload: Record<string, unknown> = {
        version: "1.0",
        agent_id: options.agentId,
        attester_id: options.attesterId,
        attester_public_key: attesterPub,
        claim_type: options.claimType,
        claims: { ...options.claims },
        issued_at: now.toISOString().replace(/\.\d{3}Z$/, "Z"),
        expires_at: expires.toISOString().replace(/\.\d{3}Z$/, "Z"),
    };
    if (options.evidenceUrl) {
        payload.evidence_url = options.evidenceUrl;
    }

    const dataBytes = new TextEncoder().encode(canonicalize(payload));
    const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", privKey, dataBytes);
    const sigBytes = new Uint8Array(sigBuf);
    let binary = "";
    for (let i = 0; i < sigBytes.length; i++) binary += String.fromCharCode(sigBytes[i]);

    return {
        ...payload,
        signature: btoa(binary),
    } as ThirdPartyAttestation;
}

/**
 * Verifies a CREDUENT-005 third-party endorsement signature, expiry, and bindings.
 */
export async function verifyThirdPartyAttestation(
    options: VerifyThirdPartyAttestationOptions
): Promise<ThirdPartyAttestationResult> {
    const end = options.endorsement;
    const agentId = String(end?.agent_id ?? "");
    const attesterId = String(end?.attester_id ?? "");
    const claimType = String(end?.claim_type ?? "");
    const attesterPub = String(end?.attester_public_key ?? "");

    const fail = (reason: string): ThirdPartyAttestationResult => ({
        valid: false,
        agent_id: agentId,
        attester_id: attesterId,
        claim_type: claimType,
        reason,
    });

    if (!agentId || !attesterId || !claimType) {
        return fail("Missing agent_id, attester_id, or claim_type");
    }
    if (options.expectedAgentId && agentId !== options.expectedAgentId) {
        return fail(`Endorsement agent_id '${agentId}' does not match '${options.expectedAgentId}'`);
    }
    if (options.requiredClaimType && claimType !== options.requiredClaimType) {
        return fail(`Endorsement claim_type '${claimType}' does not match '${options.requiredClaimType}'`);
    }
    if (options.trustedAttesterKeys && !options.trustedAttesterKeys.includes(attesterPub)) {
        return fail("Attester public key is not in trustedAttesterKeys");
    }
    if (end.evidence_url) {
        try {
            assertSafeTargetUrl(String(end.evidence_url), false);
        } catch (err) {
            return fail(err instanceof Error ? err.message : String(err));
        }
    }

    const expMs = parseIsoUtcMs(end.expires_at);
    if (expMs === null || expMs <= Date.now()) {
        return fail("Endorsement is expired or has invalid expires_at");
    }

    if (!(await verifyJcsEd25519(end, attesterPub))) {
        return fail("Invalid third-party attestation signature");
    }

    return {
        valid: true,
        agent_id: agentId,
        attester_id: attesterId,
        claim_type: claimType,
        reason: "ok",
    };
}

