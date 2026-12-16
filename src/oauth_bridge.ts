import {
    createPrivateKey,
    createPublicKey,
    randomUUID,
    sign as cryptoSign,
    verify as cryptoVerify,
} from "crypto";

export const RFC8693_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
export const CREDUENT_CDT_TOKEN_TYPE = "urn:creduent:params:oauth:token-type:cdt";
export const CREDUENT_CONSENT_GRANT_TYPE = "urn:creduent:params:oauth:token-type:consent-grant";
export const OAUTH_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

export interface EnterpriseJwtResult {
    valid: boolean;
    claims?: Record<string, unknown>;
    subject?: string;
    scopes: string[];
    actorChain: string[];
    error?: string;
    errorCode?: string;
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function b64urlEncode(data: Buffer): string {
    return data.toString("base64url");
}

function b64urlDecode(data: string): Buffer {
    return Buffer.from(data, "base64url");
}

function extractRawEd25519Pub(publicKey: string): Buffer {
    const trimmed = publicKey.trim();
    if (trimmed.includes("BEGIN PUBLIC KEY")) {
        const keyObj = createPublicKey(trimmed);
        const der = keyObj.export({ type: "spki", format: "der" });
        return der.subarray(der.length - 32);
    }
    const rawB64 = trimmed.startsWith("ed25519:") ? trimmed.slice(8) : trimmed;
    const raw = Buffer.from(rawB64, "base64");
    if (raw.length !== 32) {
        throw new Error(`Invalid Ed25519 public key length: ${raw.length}`);
    }
    return raw;
}

function loadPublicKeyObject(pubInput: string) {
    const trimmed = pubInput.trim();
    if (trimmed.includes("BEGIN PUBLIC KEY")) {
        return createPublicKey(trimmed);
    }
    const raw = extractRawEd25519Pub(trimmed);
    return createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
        format: "der",
        type: "spki",
    });
}

export function buildActorClaim(actorChain: string[]): Record<string, unknown> | undefined {
    const cleaned = actorChain.filter(Boolean);
    if (cleaned.length === 0) return undefined;
    let node: Record<string, unknown> = { sub: cleaned[cleaned.length - 1] };
    for (let i = cleaned.length - 2; i >= 0; i--) {
        node = { sub: cleaned[i], act: node };
    }
    return node;
}

function flattenActorClaim(act: unknown): string[] {
    const chain: string[] = [];
    let cur = act as Record<string, unknown> | undefined;
    while (cur && typeof cur === "object" && typeof cur.sub === "string") {
        chain.push(cur.sub);
        cur = cur.act as Record<string, unknown> | undefined;
    }
    return chain;
}

export function buildTokenExchangeRequest(params: {
    subjectToken: string;
    subjectTokenType?: string;
    requestedTokenType?: string;
    actorToken?: string;
    resource?: string;
    audience?: string;
    scope?: string | string[];
}): Record<string, string> {
    const payload: Record<string, string> = {
        grant_type: RFC8693_GRANT_TYPE,
        subject_token: params.subjectToken,
        subject_token_type: params.subjectTokenType ?? CREDUENT_CDT_TOKEN_TYPE,
        requested_token_type: params.requestedTokenType ?? OAUTH_ACCESS_TOKEN_TYPE,
    };
    if (params.actorToken) {
        payload.actor_token = params.actorToken;
        payload.actor_token_type = CREDUENT_CDT_TOKEN_TYPE;
    }
    if (params.resource) payload.resource = params.resource;
    if (params.audience) payload.audience = params.audience;
    if (params.scope) {
        payload.scope = Array.isArray(params.scope) ? params.scope.join(" ") : params.scope;
    }
    return payload;
}

export function issueEnterpriseJwt(params: {
    issuer: string;
    subject: string;
    audience: string;
    scopes: string[];
    privateKeyPem: string;
    kid?: string;
    actorChain?: string[];
    ttlSeconds?: number;
    extraClaims?: Record<string, unknown>;
    now?: number;
}): string {
    const issuedAt = Math.floor(params.now !== undefined ? params.now : Date.now() / 1000);
    const expiresAt = issuedAt + Math.max(1, Math.floor(params.ttlSeconds ?? 300));

    const header: Record<string, unknown> = { alg: "EdDSA", typ: "JWT" };
    if (params.kid) header.kid = params.kid;

    const claims: Record<string, unknown> = {
        iss: params.issuer,
        sub: params.subject,
        aud: params.audience,
        scope: params.scopes.join(" "),
        iat: issuedAt,
        exp: expiresAt,
        jti: `urn:uuid:${randomUUID()}`,
    };
    if (params.actorChain && params.actorChain.length > 0) {
        const act = buildActorClaim(params.actorChain);
        if (act) claims.act = act;
    }
    if (params.extraClaims) {
        for (const [k, v] of Object.entries(params.extraClaims)) {
            if (!(k in claims)) claims[k] = v;
        }
    }

    const headerB64 = b64urlEncode(Buffer.from(JSON.stringify(header), "utf8"));
    const claimsB64 = b64urlEncode(Buffer.from(JSON.stringify(claims), "utf8"));
    const signingInput = Buffer.from(`${headerB64}.${claimsB64}`, "ascii");

    const privKey = createPrivateKey(params.privateKeyPem);
    const sigB64 = b64urlEncode(cryptoSign(null, signingInput, privKey));
    return `${headerB64}.${claimsB64}.${sigB64}`;
}

export function verifyEnterpriseJwt(params: {
    token: string;
    publicKey: string;
    audience?: string;
    issuer?: string;
    now?: number;
}): EnterpriseJwtResult {
    const parts = params.token.split(".");
    if (parts.length !== 3) {
        return { valid: false, scopes: [], actorChain: [], error: "Malformed JWT.", errorCode: "JWT_MALFORMED" };
    }

    let header: Record<string, unknown>;
    let claims: Record<string, unknown>;
    let sigBytes: Buffer;
    try {
        header = JSON.parse(b64urlDecode(parts[0]).toString("utf8"));
        claims = JSON.parse(b64urlDecode(parts[1]).toString("utf8"));
        sigBytes = b64urlDecode(parts[2]);
    } catch {
        return { valid: false, scopes: [], actorChain: [], error: "Failed to decode JWT segments.", errorCode: "JWT_MALFORMED" };
    }

    if (header.alg !== "EdDSA") {
        return { valid: false, scopes: [], actorChain: [], error: "Unsupported JWT alg; expected EdDSA.", errorCode: "JWT_MALFORMED" };
    }

    try {
        const pubObj = loadPublicKeyObject(params.publicKey);
        const ok = cryptoVerify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "ascii"), pubObj, sigBytes);
        if (!ok) {
            return { valid: false, scopes: [], actorChain: [], error: "JWT EdDSA signature invalid.", errorCode: "JWT_SIGNATURE_INVALID" };
        }
    } catch {
        return { valid: false, scopes: [], actorChain: [], error: "JWT EdDSA signature invalid.", errorCode: "JWT_SIGNATURE_INVALID" };
    }

    const nowTs = Math.floor(params.now !== undefined ? params.now : Date.now() / 1000);
    if (typeof claims.exp !== "number" || nowTs > claims.exp) {
        return { valid: false, scopes: [], actorChain: [], error: "JWT expired.", errorCode: "JWT_EXPIRED" };
    }

    if (params.issuer !== undefined && claims.iss !== params.issuer) {
        return { valid: false, scopes: [], actorChain: [], error: "JWT issuer mismatch.", errorCode: "JWT_ISSUER_MISMATCH" };
    }

    if (params.audience !== undefined) {
        const aud = claims.aud;
        const audOk = aud === params.audience || (Array.isArray(aud) && aud.includes(params.audience));
        if (!audOk) {
            return { valid: false, scopes: [], actorChain: [], error: "JWT audience mismatch.", errorCode: "JWT_AUDIENCE_MISMATCH" };
        }
    }

    const scopeStr = typeof claims.scope === "string" ? claims.scope : "";
    const scopes = scopeStr.split(/\s+/).filter(Boolean);
    const actorChain = flattenActorClaim(claims.act);

    return {
        valid: true,
        claims,
        subject: typeof claims.sub === "string" ? claims.sub : undefined,
        scopes,
        actorChain,
    };
}

export function exportCimdMetadata(params: {
    creduentUri: string;
    clientId: string;
    clientName: string;
    publicKey: string;
    redirectUris?: string[];
    scopes?: string[];
}): Record<string, unknown> {
    const rawPub = extractRawEd25519Pub(params.publicKey);
    let clientUri = params.clientId;
    try {
        clientUri = new URL(params.clientId).origin;
    } catch {
        // leave as provided if not a standard URL
    }

    return {
        client_id: params.clientId,
        client_name: params.clientName,
        client_uri: clientUri,
        creduent_uri: params.creduentUri,
        redirect_uris: params.redirectUris ?? [],
        grant_types: ["authorization_code", RFC8693_GRANT_TYPE],
        response_types: ["code"],
        token_endpoint_auth_method: "private_key_jwt",
        scope: (params.scopes ?? []).join(" "),
        jwks: {
            keys: [
                {
                    kty: "OKP",
                    crv: "Ed25519",
                    use: "sig",
                    alg: "EdDSA",
                    kid: params.creduentUri,
                    x: b64urlEncode(rawPub),
                },
            ],
        },
    };
}
