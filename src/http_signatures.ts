import {
    createHash,
    createPrivateKey,
    createPublicKey,
    randomUUID,
    sign as cryptoSign,
    timingSafeEqual,
    verify as cryptoVerify,
} from "crypto";

export interface HttpSignatureResult {
    valid: boolean;
    keyid?: string;
    coveredComponents: string[];
    created?: number;
    expires?: number;
    nonce?: string;
    tag?: string;
    error?: string;
    errorCode?: string;
}

export interface SignHttpRequestOptions {
    method: string;
    url: string;
    privateKeyPem: string;
    keyid: string;
    headers?: Record<string, string>;
    body?: string | Uint8Array;
    additionalComponents?: string[];
    label?: string;
    created?: number;
    expiresInSeconds?: number;
    nonce?: string;
    tag?: string;
}

export interface VerifyHttpRequestOptions {
    method: string;
    url: string;
    headers: Record<string, string>;
    body?: string | Uint8Array;
    trustedPublicKeys?: Record<string, string>;
    keyResolver?: (keyid: string) => string | undefined;
    maxAgeSeconds?: number;
    maxClockSkewSeconds?: number;
    seenNonces?: Set<string>;
    label?: string;
    now?: number;
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function toBytes(body?: string | Uint8Array): Buffer {
    if (body === undefined || body === null) {
        return Buffer.alloc(0);
    }
    if (typeof body === "string") {
        return Buffer.from(body, "utf8");
    }
    return Buffer.from(body);
}

/**
 * Compute an RFC 9530 SHA-256 Content-Digest header value.
 */
export function computeContentDigest(body: string | Uint8Array): string {
    const hash = createHash("sha256").update(toBytes(body)).digest("base64");
    return `sha-256=:${hash}:`;
}

function loadPublicKeyObject(pubInput: string) {
    const trimmed = pubInput.trim();
    if (trimmed.includes("BEGIN PUBLIC KEY")) {
        return createPublicKey(trimmed);
    }
    const rawB64 = trimmed.startsWith("ed25519:") ? trimmed.slice(8) : trimmed;
    const rawBytes = Buffer.from(rawB64, "base64");
    if (rawBytes.length !== 32) {
        throw new Error(`Invalid Ed25519 public key length: ${rawBytes.length}`);
    }
    const der = Buffer.concat([ED25519_SPKI_PREFIX, rawBytes]);
    return createPublicKey({ key: der, format: "der", type: "spki" });
}

function resolveComponent(
    component: string,
    method: string,
    url: string,
    lowerHeaders: Record<string, string>
): string | undefined {
    if (component === "@method") {
        return method.toUpperCase();
    }
    if (component === "@target-uri") {
        return url;
    }
    if (component.startsWith("@")) {
        const parsed = new URL(url);
        if (component === "@authority") return parsed.host.toLowerCase();
        if (component === "@path") return parsed.pathname || "/";
        if (component === "@scheme") return parsed.protocol.replace(":", "").toLowerCase();
        if (component === "@query") return parsed.search || "?";
        return undefined;
    }
    const val = lowerHeaders[component.toLowerCase()];
    if (val === undefined) {
        return undefined;
    }
    return val.trim().replace(/\s+/g, " ");
}

function buildSignatureBase(
    components: string[],
    sigParamsValue: string,
    method: string,
    url: string,
    lowerHeaders: Record<string, string>
): string {
    const lines: string[] = [];
    for (const comp of components) {
        const val = resolveComponent(comp, method, url, lowerHeaders);
        if (val === undefined) {
            throw new Error(`Missing covered component '${comp}'`);
        }
        lines.push(`"${comp}": ${val}`);
    }
    lines.push(`"@signature-params": ${sigParamsValue}`);
    return lines.join("\n");
}

/**
 * Sign an HTTP request per RFC 9421 / CREDUENT-015 using Ed25519.
 */
export function signHttpRequest(options: SignHttpRequestOptions): Record<string, string> {
    const {
        method,
        url,
        privateKeyPem,
        keyid,
        headers = {},
        body,
        additionalComponents = [],
        label = "sig1",
        created,
        expiresInSeconds,
        nonce,
        tag = "creduent-agent-http",
    } = options;

    if (!keyid || typeof keyid !== "string") {
        throw new Error("keyid must be a non-empty creduent:// or DID string");
    }

    const lowerHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
        lowerHeaders[k.toLowerCase()] = v;
    }

    const bodyBytes = toBytes(body);
    const components: string[] = ["@method", "@target-uri"];
    const emitted: Record<string, string> = {};

    if (bodyBytes.length > 0) {
        const digestVal = computeContentDigest(bodyBytes);
        emitted["Content-Digest"] = digestVal;
        lowerHeaders["content-digest"] = digestVal;
        components.push("content-digest");
    }

    for (const extra of additionalComponents) {
        const c = extra.trim().toLowerCase();
        if (c && !components.includes(c)) {
            components.push(c);
        }
    }

    const createdTs = Math.floor(created !== undefined ? created : Date.now() / 1000);
    const expiresTs = expiresInSeconds !== undefined ? Math.floor(createdTs + expiresInSeconds) : undefined;
    const nonceVal = nonce !== undefined ? nonce : randomUUID();

    const compStr = components.map((c) => `"${c}"`).join(" ");
    const paramParts: string[] = [`created=${createdTs}`];
    if (expiresTs !== undefined) {
        paramParts.push(`expires=${expiresTs}`);
    }
    paramParts.push(`keyid="${keyid}"`);
    paramParts.push('alg="ed25519"');
    if (nonceVal) {
        paramParts.push(`nonce="${nonceVal}"`);
    }
    if (tag) {
        paramParts.push(`tag="${tag}"`);
    }

    const sigParamsValue = `(${compStr});${paramParts.join(";")}`;
    const sigBase = buildSignatureBase(components, sigParamsValue, method, url, lowerHeaders);

    const privKey = createPrivateKey(privateKeyPem);
    const sigB64 = cryptoSign(null, Buffer.from(sigBase, "ascii"), privKey).toString("base64");

    emitted["Signature-Input"] = `${label}=${sigParamsValue}`;
    emitted["Signature"] = `${label}=:${sigB64}:`;
    return emitted;
}

function parseSigInput(headerVal: string, targetLabel?: string) {
    const regex = /([a-zA-Z0-9_-]+)=(\(([^)]*)\)(;[^,]+)?)/g;
    let match: RegExpExecArray | null;
    while ((match = regex.exec(headerVal)) !== null) {
        const lbl = match[1];
        if (targetLabel && lbl !== targetLabel) {
            continue;
        }
        const sigParamsValue = match[2];
        const innerComps = match[3];
        const rawParams = match[4] || "";

        const components: string[] = [];
        const compRe = /"([^"]+)"/g;
        let cm: RegExpExecArray | null;
        while ((cm = compRe.exec(innerComps)) !== null) {
            components.push(cm[1]);
        }

        const params: Record<string, string> = {};
        const paramRe = /;([a-zA-Z0-9_-]+)=("[^"]*"|[^;,\s]+)/g;
        let pm: RegExpExecArray | null;
        while ((pm = paramRe.exec(rawParams)) !== null) {
            const k = pm[1].toLowerCase();
            let v = pm[2];
            if (v.startsWith('"') && v.endsWith('"')) {
                v = v.slice(1, -1);
            }
            params[k] = v;
        }
        return { lbl, components, sigParamsValue, params };
    }
    return undefined;
}

function extractSignature(headerVal: string, lbl: string): Buffer | undefined {
    const escaped = lbl.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const m = headerVal.match(new RegExp(`(?:^|,)\\s*${escaped}=:([A-Za-z0-9+/=]+):`));
    if (!m) {
        return undefined;
    }
    return Buffer.from(m[1], "base64");
}

/**
 * Verify an RFC 9421 / CREDUENT-015 signed HTTP request.
 */
export function verifyHttpRequest(options: VerifyHttpRequestOptions): HttpSignatureResult {
    const {
        method,
        url,
        headers,
        body,
        trustedPublicKeys = {},
        keyResolver,
        maxAgeSeconds = 300,
        maxClockSkewSeconds = 60,
        seenNonces,
        label,
        now,
    } = options;

    const lowerHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers || {})) {
        lowerHeaders[k.toLowerCase()] = v;
    }

    const sigInputHdr = lowerHeaders["signature-input"];
    const sigHdr = lowerHeaders["signature"];
    if (!sigInputHdr || !sigHdr) {
        return {
            valid: false,
            coveredComponents: [],
            error: "Missing Signature or Signature-Input header.",
            errorCode: "HTTP_SIG_MISSING",
        };
    }

    const parsed = parseSigInput(sigInputHdr, label);
    if (!parsed) {
        return {
            valid: false,
            coveredComponents: [],
            error: "Malformed Signature-Input header.",
            errorCode: "HTTP_SIG_MALFORMED",
        };
    }

    const { lbl, components, sigParamsValue, params } = parsed;
    const sigBytes = extractSignature(sigHdr, lbl);
    if (!sigBytes) {
        return {
            valid: false,
            coveredComponents: components,
            error: `Missing or malformed Signature for label '${lbl}'.`,
            errorCode: "HTTP_SIG_MALFORMED",
        };
    }

    const alg = params["alg"];
    const keyid = params["keyid"];
    const createdRaw = params["created"];
    const expiresRaw = params["expires"];
    const nonceVal = params["nonce"];
    const tagVal = params["tag"];

    if (alg !== "ed25519" || !keyid || !createdRaw || !/^-?\d+$/.test(createdRaw)) {
        return {
            valid: false,
            keyid,
            coveredComponents: components,
            error: 'Signature-Input requires alg="ed25519", keyid, and integer created.',
            errorCode: "HTTP_SIG_MALFORMED",
        };
    }

    if (expiresRaw !== undefined && !/^-?\d+$/.test(expiresRaw)) {
        return {
            valid: false,
            keyid,
            coveredComponents: components,
            error: "Invalid integer expires timestamp.",
            errorCode: "HTTP_SIG_MALFORMED",
        };
    }

    const createdTs = Number.parseInt(createdRaw, 10);
    const expiresTs = expiresRaw !== undefined ? Number.parseInt(expiresRaw, 10) : undefined;
    const nowTs = Math.floor(now !== undefined ? now : Date.now() / 1000);

    if (createdTs > nowTs + maxClockSkewSeconds) {
        return {
            valid: false,
            keyid,
            coveredComponents: components,
            created: createdTs,
            expires: expiresTs,
            nonce: nonceVal,
            tag: tagVal,
            error: "Signature created timestamp is in the future.",
            errorCode: "HTTP_SIG_EXPIRED",
        };
    }
    if (nowTs - createdTs > maxAgeSeconds) {
        return {
            valid: false,
            keyid,
            coveredComponents: components,
            created: createdTs,
            expires: expiresTs,
            nonce: nonceVal,
            tag: tagVal,
            error: "Signature created timestamp exceeded maxAgeSeconds.",
            errorCode: "HTTP_SIG_EXPIRED",
        };
    }
    if (expiresTs !== undefined && nowTs > expiresTs) {
        return {
            valid: false,
            keyid,
            coveredComponents: components,
            created: createdTs,
            expires: expiresTs,
            nonce: nonceVal,
            tag: tagVal,
            error: "Signature has expired.",
            errorCode: "HTTP_SIG_EXPIRED",
        };
    }

    const nonceCacheKey = nonceVal ? `${keyid}|${nonceVal}` : undefined;
    if (seenNonces) {
        if (!nonceCacheKey) {
            return {
                valid: false,
                keyid,
                coveredComponents: components,
                created: createdTs,
                expires: expiresTs,
                tag: tagVal,
                error: "Nonce parameter is required when anti-replay is enabled.",
                errorCode: "HTTP_SIG_REPLAY",
            };
        }
        if (seenNonces.has(nonceCacheKey)) {
            return {
                valid: false,
                keyid,
                coveredComponents: components,
                created: createdTs,
                expires: expiresTs,
                nonce: nonceVal,
                tag: tagVal,
                error: "Replayed HTTP signature nonce detected.",
                errorCode: "HTTP_SIG_REPLAY",
            };
        }
    }

    const bodyBytes = toBytes(body);
    if (components.includes("content-digest") || (lowerHeaders["content-digest"] !== undefined && bodyBytes.length > 0)) {
        const actualDigest = Buffer.from(lowerHeaders["content-digest"] || "", "utf8");
        const expectedDigest = Buffer.from(computeContentDigest(bodyBytes), "utf8");
        if (actualDigest.length !== expectedDigest.length || !timingSafeEqual(actualDigest, expectedDigest)) {
            return {
                valid: false,
                keyid,
                coveredComponents: components,
                created: createdTs,
                expires: expiresTs,
                nonce: nonceVal,
                tag: tagVal,
                error: "Content-Digest does not match request body.",
                errorCode: "HTTP_SIG_DIGEST_MISMATCH",
            };
        }
    }

    const pubStr = trustedPublicKeys[keyid] ?? (keyResolver ? keyResolver(keyid) : undefined);
    if (!pubStr) {
        return {
            valid: false,
            keyid,
            coveredComponents: components,
            created: createdTs,
            expires: expiresTs,
            nonce: nonceVal,
            tag: tagVal,
            error: `Public key not found for keyid '${keyid}'.`,
            errorCode: "HTTP_SIG_KEY_NOT_FOUND",
        };
    }

    let sigBase: string;
    try {
        sigBase = buildSignatureBase(components, sigParamsValue, method, url, lowerHeaders);
    } catch (err) {
        return {
            valid: false,
            keyid,
            coveredComponents: components,
            created: createdTs,
            expires: expiresTs,
            nonce: nonceVal,
            tag: tagVal,
            error: err instanceof Error ? err.message : "Malformed covered components.",
            errorCode: "HTTP_SIG_MALFORMED",
        };
    }

    try {
        const pubObj = loadPublicKeyObject(pubStr);
        const ok = cryptoVerify(null, Buffer.from(sigBase, "ascii"), pubObj, sigBytes);
        if (!ok) {
            return {
                valid: false,
                keyid,
                coveredComponents: components,
                created: createdTs,
                expires: expiresTs,
                nonce: nonceVal,
                tag: tagVal,
                error: "HTTP Message Signature Ed25519 verification failed.",
                errorCode: "HTTP_SIG_INVALID",
            };
        }
    } catch {
        return {
            valid: false,
            keyid,
            coveredComponents: components,
            created: createdTs,
            expires: expiresTs,
            nonce: nonceVal,
            tag: tagVal,
            error: "HTTP Message Signature Ed25519 verification failed.",
            errorCode: "HTTP_SIG_INVALID",
        };
    }

    if (seenNonces && nonceCacheKey) {
        seenNonces.add(nonceCacheKey);
    }

    return {
        valid: true,
        keyid,
        coveredComponents: components,
        created: createdTs,
        expires: expiresTs,
        nonce: nonceVal,
        tag: tagVal,
    };
}
