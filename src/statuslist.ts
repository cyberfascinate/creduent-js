import { canonicalize, verifySignature } from "./crypto.js";

const MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024;

export interface StatusListDocument {
    version: string;
    id: string;
    issuer: string;
    purpose?: string;
    encoding?: string;
    bit_size?: number;
    issued_at?: string;
    expires_at: string;
    encoded_list: string;
    signature: string;
    [key: string]: unknown;
}

export interface StatusListCheckOptions {
    statusList: StatusListDocument;
    index: number;
    registryPublicKey: string;
}

export interface StatusListResult {
    valid: boolean;
    revoked: boolean;
    index: number;
    list_id: string;
    reason: string;
}

function toBase64UrlNoPad(bytes: Uint8Array): string {
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str: string): Uint8Array {
    const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "==".slice(0, (4 - (str.length % 4)) % 4);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

async function gzipCompress(raw: Uint8Array): Promise<Uint8Array> {
    const cs = new CompressionStream("gzip");
    const bufPromise = new Response(cs.readable).arrayBuffer();
    const writer = cs.writable.getWriter();
    await writer.write(raw as unknown as BufferSource);
    await writer.close();
    const buf = await bufPromise;
    return new Uint8Array(buf);
}

async function gzipDecompress(compressed: Uint8Array): Promise<Uint8Array> {
    const ds = new DecompressionStream("gzip");
    const bufPromise = new Response(ds.readable).arrayBuffer();
    const writer = ds.writable.getWriter();
    await writer.write(compressed as unknown as BufferSource);
    await writer.close();
    const buf = await bufPromise;
    if (buf.byteLength > MAX_DECOMPRESSED_BYTES) {
        throw new Error("StatusList exceeds maximum allowed size");
    }
    return new Uint8Array(buf);
}

/**
 * Encodes revoked indices into a CREDUENT-010 gzip+base64url bitstring.
 */
export async function encodeStatusList(
    revokedIndices: number[],
    minBytes = 16384
): Promise<string> {
    const valid = revokedIndices.filter((i) => Number.isInteger(i) && i >= 0);
    const maxIdx = valid.length > 0 ? Math.max(...valid) : 0;
    const byteLen = Math.max(minBytes, (maxIdx >> 3) + 1);
    const buf = new Uint8Array(byteLen);
    for (const idx of valid) {
        buf[idx >> 3] |= 0x80 >> (idx & 7);
    }
    const gz = await gzipCompress(buf);
    return toBase64UrlNoPad(gz);
}

/**
 * Verifies a signed CREDUENT-010 StatusList and checks bit `index` in O(1).
 */
export async function checkStatusList(options: StatusListCheckOptions): Promise<StatusListResult> {
    const sl = options.statusList;
    const index = options.index;
    const listId = String(sl?.id ?? "");

    const fail = (reason: string): StatusListResult => ({
        valid: false,
        revoked: true,
        index,
        list_id: listId,
        reason,
    });

    if (!Number.isInteger(index) || index < 0) {
        return fail("Status index must be a non-negative integer");
    }
    if (!options.registryPublicKey.startsWith("ed25519:")) {
        return fail("registryPublicKey must use 'ed25519:<base64>' format");
    }

    const expMs = Date.parse(String(sl?.expires_at ?? ""));
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
        return fail("StatusList is expired or has invalid expires_at");
    }

    const rawSig = String(sl?.signature ?? "");
    if (!rawSig) {
        return fail("Missing signature on StatusList");
    }
    const sigB64 = rawSig.startsWith("ed25519:") ? rawSig.slice("ed25519:".length) : rawSig;
    const body: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(sl)) {
        if (k !== "signature") body[k] = v;
    }

    if (!(await verifySignature(options.registryPublicKey, sigB64, canonicalize(body)))) {
        return fail("Invalid StatusList signature");
    }

    const encoding = String(sl?.encoding ?? "gzip+base64url");
    if (typeof sl?.encoded_list !== "string" || !sl.encoded_list) {
        return fail("Missing encoded_list");
    }

    let rawBits: Uint8Array;
    try {
        const compressed = fromBase64Url(sl.encoded_list);
        if (encoding === "gzip+base64url") {
            rawBits = await gzipDecompress(compressed);
        } else if (encoding === "base64url") {
            rawBits = compressed;
        } else {
            return fail(`Unsupported encoding '${encoding}'`);
        }
    } catch (err) {
        return fail(`Failed to decode StatusList bitstring: ${err instanceof Error ? err.message : String(err)}`);
    }

    const byteIdx = index >> 3;
    if (byteIdx >= rawBits.length) {
        return fail(`Index ${index} out of bounds for bitvector of ${rawBits.length * 8} bits`);
    }

    const revoked = (rawBits[byteIdx] & (0x80 >> (index & 7))) !== 0;
    return {
        valid: true,
        revoked,
        index,
        list_id: listId,
        reason: revoked ? "revoked" : "ok",
    };
}

