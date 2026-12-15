import { createPrivateKey, randomUUID, sign } from "crypto";
import { canonicalize, verifySignature } from "./crypto.js";

export interface DelegationVerifyResult {
    valid: boolean;
    error?: string;
    errorCode?: string;
    chainDepth: number;
    rootDelegator?: string;
    leafDelegate?: string;
    allowedCapabilities?: string[];
    allowedTools?: string[];
    maxReversibility?: string;
}

const REVERSIBILITY_ORDER: Record<string, number> = {
    "read-only": 0,
    "reversible": 1,
    "external-reversible": 2,
    "irreversible": 3,
};

/**
 * Constructs, JCS-canonicalizes, and signs a Creduent Delegation Token (CDT).
 * Compliant with CREDUENT-007 Section 3 and Section 6.1.
 */
export function signDelegation(params: {
    delegatorPrivateKeyPem: string;
    delegatorUri: string;
    delegateUri: string;
    delegatePublicKey: string;
    constraints: Record<string, unknown>;
    intentHash?: string;
    ttlSeconds?: number;
    tokenId?: string;
    issuedAt?: string;
}): Record<string, unknown> {
    const {
        delegatorPrivateKeyPem,
        delegatorUri,
        delegateUri,
        delegatePublicKey,
        constraints,
        intentHash,
        ttlSeconds = 3600,
        tokenId,
        issuedAt,
    } = params;

    if (!delegatorUri?.startsWith("creduent://") && !delegatorUri?.startsWith("agent://")) {
        throw new Error("delegatorUri must be a valid 'creduent://' (or legacy 'agent://') URI");
    }
    if (!delegateUri?.startsWith("creduent://") && !delegateUri?.startsWith("agent://")) {
        throw new Error("delegateUri must be a valid 'creduent://' (or legacy 'agent://') URI");
    }
    if (!delegatePublicKey?.startsWith("ed25519:")) {
        throw new Error("delegatePublicKey must be in 'ed25519:<base64>' format");
    }
    if (!constraints || typeof constraints !== "object") {
        throw new Error("constraints must be an object");
    }

    const now = issuedAt ? new Date(issuedAt) : new Date();
    const expires = new Date(now.getTime() + ttlSeconds * 1000);

    const cdt: Record<string, unknown> = {
        version: "1.0",
        token_id: tokenId || `urn:uuid:${globalThis.crypto.randomUUID()}`,
        issued_at: now.toISOString().replace(/\.\d{3}Z$/, "Z"),
        expires_at: expires.toISOString().replace(/\.\d{3}Z$/, "Z"),
        delegator: delegatorUri,
        delegate: delegateUri,
        delegate_public_key: delegatePublicKey,
        constraints,
    };

    if (intentHash) {
        cdt.intent_hash = intentHash;
    }

    const canonical = canonicalize(cdt);
    const privateKey = createPrivateKey(delegatorPrivateKeyPem);
    const sigBytes = sign(null, Buffer.from(canonical, "utf-8"), privateKey);
    cdt.signature = sigBytes.toString("base64");

    return cdt;
}

/**
 * Computes a Proof-of-Possession (PoP) signature header per CREDUENT-007 Section 3.3.
 */
export function signPopHeader(params: {
    delegatePrivateKeyPem: string;
    httpMethod: string;
    uriPath: string;
    tokenId: string;
    timestamp?: string;
}): { popSignature: string; timestamp: string } {
    const { delegatePrivateKeyPem, httpMethod, uriPath, tokenId } = params;
    const timestamp = params.timestamp || new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

    const message = `${httpMethod.toUpperCase()}|${uriPath}|${timestamp}|${tokenId}`;
    const privateKey = createPrivateKey(delegatePrivateKeyPem);
    const sigBytes = sign(null, Buffer.from(message, "utf-8"), privateKey);

    return {
        popSignature: sigBytes.toString("base64"),
        timestamp,
    };
}

/**
 * Verifies a Proof-of-Possession (PoP) signature header per CREDUENT-007 Section 3.3.
 */
export async function verifyPopHeader(params: {
    popSignature: string;
    timestamp: string;
    delegatePublicKey: string;
    httpMethod: string;
    uriPath: string;
    tokenId: string;
    maxSkewSeconds?: number;
}): Promise<boolean> {
    const { popSignature, timestamp, delegatePublicKey, httpMethod, uriPath, tokenId, maxSkewSeconds = 60 } = params;

    if (!popSignature || !timestamp || !delegatePublicKey) {
        return false;
    }

    try {
        const ts = new Date(timestamp).getTime();
        const now = Date.now();
        const skew = Math.abs((now - ts) / 1000);
        if (skew > maxSkewSeconds) {
            return false;
        }

        const message = `${httpMethod.toUpperCase()}|${uriPath}|${timestamp}|${tokenId}`;
        const prefix = "ed25519:";
        if (!delegatePublicKey.startsWith(prefix)) return false;

        const rawKey = Uint8Array.from(atob(delegatePublicKey.slice(prefix.length)), (c) => c.charCodeAt(0));
        const cryptoKey = await globalThis.crypto.subtle.importKey("raw", rawKey, { name: "Ed25519" }, false, [
            "verify",
        ]);

        const sigBytes = Uint8Array.from(atob(popSignature), (c) => c.charCodeAt(0));
        const dataBytes = new TextEncoder().encode(message);

        return await globalThis.crypto.subtle.verify({ name: "Ed25519" }, cryptoKey, sigBytes, dataBytes);
    } catch {
        return false;
    }
}

/**
 * Verifies a recursive chain of Creduent Delegation Tokens (CDTs).
 */
export async function verifyDelegationChain(params: {
    cdtChain: Array<Record<string, unknown>>;
    targetAction?: string;
    requiredCapability?: string;
    popSignature?: string;
    popTimestamp?: string;
    httpMethod?: string;
    uriPath?: string;
    trustedPublicKeys?: Record<string, string>;
    maxChainDepth?: number;
    maxClockSkewSeconds?: number;
}): Promise<DelegationVerifyResult> {
    const {
        cdtChain,
        targetAction,
        requiredCapability,
        popSignature,
        popTimestamp,
        httpMethod,
        uriPath,
        trustedPublicKeys = {},
        maxChainDepth = 8,
        maxClockSkewSeconds = 300,
    } = params;

    if (!Array.isArray(cdtChain) || cdtChain.length === 0) {
        return {
            valid: false,
            error: "Delegation chain is empty or malformed",
            errorCode: "CDT_MALFORMED",
            chainDepth: 0,
        };
    }

    if (cdtChain.length > maxChainDepth) {
        return {
            valid: false,
            error: `Delegation chain length (${cdtChain.length}) exceeds maximum allowed depth (${maxChainDepth})`,
            errorCode: "CDT_CHAIN_DEPTH_EXCEEDED",
            chainDepth: cdtChain.length,
        };
    }

    const now = Date.now();
    let prevToken: Record<string, unknown> | null = null;

    for (let i = 0; i < cdtChain.length; i++) {
        const cdt = cdtChain[i];

        const requiredFields = [
            "version",
            "token_id",
            "issued_at",
            "expires_at",
            "delegator",
            "delegate",
            "delegate_public_key",
            "constraints",
            "signature",
        ];

        for (const field of requiredFields) {
            if (!(field in cdt)) {
                return {
                    valid: false,
                    error: `CDT token at index ${i} missing required field: ${field}`,
                    errorCode: "CDT_MALFORMED",
                    chainDepth: i + 1,
                };
            }
        }

        const issuedAtMs = new Date(cdt.issued_at as string).getTime();
        const expiresAtMs = new Date(cdt.expires_at as string).getTime();

        if (isNaN(issuedAtMs) || isNaN(expiresAtMs)) {
            return {
                valid: false,
                error: `Invalid timestamp in CDT at index ${i}`,
                errorCode: "CDT_MALFORMED",
                chainDepth: i + 1,
            };
        }

        if ((issuedAtMs - now) / 1000 > maxClockSkewSeconds) {
            return {
                valid: false,
                error: `CDT token at index ${i} is not yet valid (issued_at in future)`,
                errorCode: "CDT_NOT_YET_VALID",
                chainDepth: i + 1,
            };
        }

        if (expiresAtMs <= now) {
            return {
                valid: false,
                error: `CDT token at index ${i} has expired`,
                errorCode: "CDT_EXPIRED",
                chainDepth: i + 1,
            };
        }

        // Cryptographic check
        const delegatorUri = cdt.delegator as string;
        let delegatorPubkey: string | undefined;

        if (i > 0 && prevToken) {
            if (delegatorUri !== prevToken.delegate) {
                return {
                    valid: false,
                    error: `Chain continuity broken at hop ${i}: delegator ${delegatorUri} != parent delegate ${prevToken.delegate}`,
                    errorCode: "CDT_KEY_MISMATCH",
                    chainDepth: i + 1,
                };
            }
            delegatorPubkey = prevToken.delegate_public_key as string;
        } else {
            delegatorPubkey = trustedPublicKeys[delegatorUri];
        }

        if (delegatorPubkey) {
            const payloadCopy = { ...cdt };
            delete payloadCopy.signature;
            const canonical = canonicalize(payloadCopy);
            const verified = await verifySignature(delegatorPubkey, cdt.signature as string, canonical);
            if (!verified) {
                return {
                    valid: false,
                    error: `Ed25519 signature invalid for delegator ${delegatorUri} at hop ${i}`,
                    errorCode: "CDT_SIGNATURE_INVALID",
                    chainDepth: i + 1,
                };
            }
        }

        // Constraint Narrowing
        const constraints = (cdt.constraints as Record<string, unknown>) || {};
        const allowedCaps = constraints.allowed_capabilities as string[] | undefined;

        if (prevToken) {
            const prevConstraints = (prevToken.constraints as Record<string, unknown>) || {};
            const prevCaps = prevConstraints.allowed_capabilities as string[] | undefined;

            if (allowedCaps && prevCaps) {
                const prevSet = new Set(prevCaps);
                const isSubset = allowedCaps.every((c) => prevSet.has(c));
                if (!isSubset) {
                    return {
                        valid: false,
                        error: `Privilege escalation at hop ${i}: capabilities exceed parent`,
                        errorCode: "CDT_PRIVILEGE_ESCALATION",
                        chainDepth: i + 1,
                    };
                }
            }

            const childRev = constraints.max_reversibility as string | undefined;
            const parentRev = prevConstraints.max_reversibility as string | undefined;
            if (childRev && parentRev) {
                const cRank = REVERSIBILITY_ORDER[childRev] ?? 99;
                const pRank = REVERSIBILITY_ORDER[parentRev] ?? 99;
                if (cRank > pRank) {
                    return {
                        valid: false,
                        error: `Privilege escalation at hop ${i}: reversibility '${childRev}' exceeds parent '${parentRev}'`,
                        errorCode: "CDT_PRIVILEGE_ESCALATION",
                        chainDepth: i + 1,
                    };
                }
            }
        }

        prevToken = cdt;
    }

    const leafToken = cdtChain[cdtChain.length - 1];
    const leafConstraints = (leafToken.constraints as Record<string, unknown>) || {};
    const leafCaps = (leafConstraints.allowed_capabilities as string[]) || [];
    const leafTools = (leafConstraints.allowed_tools as string[]) || [];

    if (requiredCapability && !leafCaps.includes(requiredCapability)) {
        return {
            valid: false,
            error: `Required capability '${requiredCapability}' not in leaf token capabilities`,
            errorCode: "CDT_CONSTRAINT_VIOLATION",
            chainDepth: cdtChain.length,
        };
    }

    if (targetAction && leafTools.length > 0 && !leafTools.includes(targetAction)) {
        return {
            valid: false,
            error: `Target tool '${targetAction}' not in leaf token allowed_tools`,
            errorCode: "CDT_CONSTRAINT_VIOLATION",
            chainDepth: cdtChain.length,
        };
    }

    if (popSignature || popTimestamp || httpMethod || uriPath) {
        if (!popSignature || !popTimestamp) {
            return {
                valid: false,
                error: "Proof-of-Possession signature and timestamp required",
                errorCode: "CDT_POP_SIGNATURE_REQUIRED",
                chainDepth: cdtChain.length,
            };
        }

        const popValid = await verifyPopHeader({
            popSignature,
            timestamp: popTimestamp,
            delegatePublicKey: leafToken.delegate_public_key as string,
            httpMethod: httpMethod || "POST",
            uriPath: uriPath || "/",
            tokenId: leafToken.token_id as string,
        });

        if (!popValid) {
            return {
                valid: false,
                error: "Proof-of-Possession signature verification failed or timestamp expired",
                errorCode: "CDT_POP_SIGNATURE_INVALID",
                chainDepth: cdtChain.length,
            };
        }
    }

    return {
        valid: true,
        chainDepth: cdtChain.length,
        rootDelegator: cdtChain[0].delegator as string,
        leafDelegate: leafToken.delegate as string,
        allowedCapabilities: leafCaps,
        allowedTools: leafTools,
        maxReversibility: leafConstraints.max_reversibility as string | undefined,
    };
}

export interface ConsentGrant {
    version: string;
    grant_type: "user_consent";
    grant_id: string;
    issued_at: string;
    expires_at: string;
    grantor: string;
    grantor_public_key: string;
    agent_id: string;
    scopes: string[];
    intent_hash?: string;
    signature: string;
    [key: string]: unknown;
}

export interface TwoTierDelegationResult {
    valid: boolean;
    effectiveAuthority: string[];
    grantor?: string;
    agentId?: string;
    leafDelegate?: string;
    chainDepth: number;
    error?: string;
    errorCode?: string;
}

/**
 * Tier 1: Issue a JCS-canonicalized, Ed25519-signed User-to-Agent Consent Grant.
 */
export function issueConsentGrant(params: {
    grantor: string;
    grantorPrivateKeyPem: string;
    grantorPublicKey: string;
    agentId: string;
    scopes: string[];
    ttlSeconds?: number;
    intentHash?: string;
}): ConsentGrant {
    const ttl = params.ttlSeconds ?? 3600;
    if (!params.grantor || !params.agentId) {
        throw new Error("grantor and agentId are required.");
    }
    if (ttl <= 0 || ttl > 86400) {
        throw new Error("ttlSeconds must be between 1 and 86400.");
    }
    const now = new Date();
    const expires = new Date(now.getTime() + ttl * 1000);
    const payload: Record<string, unknown> = {
        version: "1.0",
        grant_type: "user_consent",
        grant_id: `urn:uuid:${randomUUID()}`,
        issued_at: now.toISOString().replace(/\.\d{3}/, ""),
        expires_at: expires.toISOString().replace(/\.\d{3}/, ""),
        grantor: params.grantor,
        grantor_public_key: params.grantorPublicKey,
        agent_id: params.agentId,
        scopes: Array.from(new Set(params.scopes.map((s) => String(s)))),
    };
    if (params.intentHash) {
        payload.intent_hash = params.intentHash;
    }
    const canonical = canonicalize(payload);
    const priv = createPrivateKey(params.grantorPrivateKeyPem);
    const sig = sign(null, Buffer.from(canonical, "utf-8"), priv).toString("base64");
    return { ...(payload as Record<string, unknown>), signature: sig } as ConsentGrant;
}

/**
 * Two-Issuer Authority Model: Effective Authority = C_platform ∩ S_grant (∩ S_cdt).
 */
export function evaluateEffectiveAuthority(
    platformCapabilities: string[],
    grantScopes: string[],
    cdtCapabilities?: string[]
): string[] {
    const grantSet = new Set(grantScopes);
    const cdtSet = cdtCapabilities ? new Set(cdtCapabilities) : null;
    const result = new Set<string>();
    for (const cap of platformCapabilities) {
        if (grantSet.has(cap) && (!cdtSet || cdtSet.has(cap))) {
            result.add(cap);
        }
    }
    return Array.from(result).sort();
}

/**
 * Verify Tier 1 Consent Grant + optional Tier 2 CDT chain and compute Effective Authority.
 */
export async function verifyTwoTierDelegation(params: {
    consentGrant: Record<string, unknown>;
    platformCapabilities: string[];
    cdtChain?: Record<string, unknown>[];
    trustedPublicKeys?: Record<string, string>;
    requiredCapability?: string;
}): Promise<TwoTierDelegationResult> {
    const g = params.consentGrant;
    const req = ["grant_type", "grant_id", "issued_at", "expires_at", "grantor", "grantor_public_key", "agent_id", "scopes", "signature"];
    if (!g || typeof g !== "object" || req.some((k) => !(k in g)) || g.grant_type !== "user_consent") {
        return { valid: false, effectiveAuthority: [], chainDepth: 0, error: "Malformed ConsentGrant.", errorCode: "GRANT_MALFORMED" };
    }

    const now = Date.now();
    const expMs = Date.parse(String(g.expires_at));
    const issMs = Date.parse(String(g.issued_at));
    if (Number.isNaN(expMs) || Number.isNaN(issMs)) {
        return { valid: false, effectiveAuthority: [], chainDepth: 0, error: "Invalid ConsentGrant timestamps.", errorCode: "GRANT_MALFORMED" };
    }
    if (expMs <= now) {
        return { valid: false, effectiveAuthority: [], chainDepth: 0, error: "ConsentGrant expired.", errorCode: "GRANT_EXPIRED" };
    }
    if (issMs > now + 5 * 60 * 1000) {
        return { valid: false, effectiveAuthority: [], chainDepth: 0, error: "ConsentGrant issued_at in future.", errorCode: "GRANT_NOT_YET_VALID" };
    }

    const copy = { ...g };
    delete copy.signature;
    const sigOk = await verifySignature(String(g.grantor_public_key), String(g.signature), canonicalize(copy));
    if (!sigOk) {
        return { valid: false, effectiveAuthority: [], chainDepth: 0, error: "ConsentGrant Ed25519 signature invalid.", errorCode: "GRANT_SIGNATURE_INVALID" };
    }

    let cdtCaps: string[] | undefined;
    let leafDelegate = String(g.agent_id);
    let chainDepth = 0;
    if (params.cdtChain && params.cdtChain.length > 0) {
        if (params.cdtChain[0].delegator !== g.agent_id) {
            return {
                valid: false,
                effectiveAuthority: [],
                chainDepth: 0,
                error: "Tier 2 CDT root delegator does not match ConsentGrant agent_id.",
                errorCode: "GRANT_AGENT_MISMATCH",
            };
        }
        const chainRes = await verifyDelegationChain({
            cdtChain: params.cdtChain,
            trustedPublicKeys: params.trustedPublicKeys,
        });
        if (!chainRes.valid) {
            return {
                valid: false,
                effectiveAuthority: [],
                chainDepth: chainRes.chainDepth ?? 0,
                error: chainRes.error,
                errorCode: chainRes.errorCode,
            };
        }
        cdtCaps = chainRes.allowedCapabilities;
        leafDelegate = chainRes.leafDelegate ?? leafDelegate;
        chainDepth = chainRes.chainDepth ?? params.cdtChain.length;
    }

    const effective = evaluateEffectiveAuthority(
        params.platformCapabilities,
        Array.isArray(g.scopes) ? g.scopes.map((s) => String(s)) : [],
        cdtCaps
    );

    if (params.requiredCapability && !effective.includes(params.requiredCapability)) {
        return {
            valid: false,
            effectiveAuthority: effective,
            grantor: String(g.grantor),
            agentId: String(g.agent_id),
            leafDelegate,
            chainDepth,
            error: `Capability '${params.requiredCapability}' not in Effective Authority.`,
            errorCode: "TWO_ISSUER_AUTHORITY_DENIED",
        };
    }

    return {
        valid: true,
        effectiveAuthority: effective,
        grantor: String(g.grantor),
        agentId: String(g.agent_id),
        leafDelegate,
        chainDepth,
    };
}

