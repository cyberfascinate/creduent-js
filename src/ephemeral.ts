/*
 * Copyright 2026 IDevSec
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { createPrivateKey, randomBytes, sign as cryptoSign } from "node:crypto";
import { canonicalize, verifySignature } from "./crypto.js";
import { verifyDelegationChain } from "./delegation.js";
import { verify } from "./verify.js";

export const MAX_EPHEMERAL_TTL_SECONDS = 3600;

export interface EphemeralPointer {
    version: string;
    type: "EphemeralSubagentPointer";
    parent_agent_id: string;
    subagent_id: string;
    subagent_public_key: string;
    capabilities: string[];
    issued_at: string;
    expires_at: string;
    ttl_seconds: number;
    nonce: string;
    signature: string;
}

export interface CreateEphemeralPointerOptions {
    parentAgentId: string;
    parentPrivateKeyPem: string;
    subagentPublicKey: string;
    capabilities: string[];
    ttlSeconds?: number;
    nonce?: string;
    delegationToken?: Record<string, unknown>;
    maxTtlSeconds?: number;
}

export interface VerifyEphemeralPointerOptions {
    parentCapabilities?: string[];
    parentRevoked?: boolean;
    requireDnssec?: boolean;
    parentDnssecVerified?: boolean;
    expectedSubagentId?: string;
    requiredCapability?: string;
    maxTtlSeconds?: number;
    nowMs?: number;
}

export interface EphemeralVerifyResult {
    valid: boolean;
    parent_agent_id: string;
    subagent_id: string;
    subagent_public_key: string;
    capabilities: string[];
    expires_at: string;
    reason: string;
}

export function createEphemeralPointer(
    opts: CreateEphemeralPointerOptions
): EphemeralPointer {
    const parentId = (opts.parentAgentId || "").trim();
    if (!parentId.includes("://")) {
        throw new Error("parentAgentId must be a valid Creduent URI");
    }
    if (!opts.subagentPublicKey?.startsWith("ed25519:")) {
        throw new Error("subagentPublicKey must start with ed25519:");
    }
    const maxTtl = opts.maxTtlSeconds ?? MAX_EPHEMERAL_TTL_SECONDS;
    const ttl = Math.trunc(opts.ttlSeconds ?? 900);
    if (ttl <= 0 || ttl > maxTtl) {
        throw new Error(`ttlSeconds must be between 1 and ${maxTtl}`);
    }

    const nonce = (opts.nonce || randomBytes(8).toString("hex")).trim();
    const nowMs = Date.now();
    const issuedAt = new Date(nowMs).toISOString().replace(/\.\d{3}Z$/, "Z");
    const expiresAt = new Date(nowMs + ttl * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

    const payload: Record<string, unknown> = {
        version: "1.0",
        type: "EphemeralSubagentPointer",
        parent_agent_id: parentId,
        subagent_id: `${parentId.split("#")[0]}#ephemeral:${nonce}`,
        subagent_public_key: opts.subagentPublicKey.trim(),
        capabilities: [...opts.capabilities],
        issued_at: issuedAt,
        expires_at: expiresAt,
        ttl_seconds: ttl,
        nonce,
    };
    if (opts.delegationToken) {
        payload.delegation_token = opts.delegationToken;
    }

    const keyObj = createPrivateKey(opts.parentPrivateKeyPem);
    const sig = cryptoSign(null, Buffer.from(canonicalize(payload), "utf-8"), keyObj);
    return {
        ...(payload as unknown as EphemeralPointer),
        signature: sig.toString("base64"),
    };
}

export async function verifyEphemeralPointer(
    pointer: Record<string, any>,
    parentPublicKey: string,
    opts: VerifyEphemeralPointerOptions = {}
): Promise<EphemeralVerifyResult> {
    const parentId = String(pointer?.parent_agent_id ?? "");
    const subId = String(pointer?.subagent_id ?? "");
    const subPub = String(pointer?.subagent_public_key ?? "");
    const caps: string[] = Array.isArray(pointer?.capabilities) ? pointer.capabilities : [];
    const expStr = String(pointer?.expires_at ?? "");

    const fail = (reason: string): EphemeralVerifyResult => ({
        valid: false,
        parent_agent_id: parentId,
        subagent_id: subId,
        subagent_public_key: subPub,
        capabilities: caps,
        expires_at: expStr,
        reason,
    });

    if (opts.parentRevoked) {
        return fail("Parent attestation is revoked");
    }
    if (opts.requireDnssec && opts.parentDnssecVerified !== true) {
        return fail("Parent domain DNSSEC verification required");
    }
    if (pointer?.type !== "EphemeralSubagentPointer") {
        return fail("Invalid pointer type");
    }
    if (!parentId || !subId.startsWith(`${parentId.split("#")[0]}#ephemeral:`)) {
        return fail("subagent_id must be anchored to parent_agent_id#ephemeral:");
    }
    if (opts.expectedSubagentId && subId !== opts.expectedSubagentId) {
        return fail("subagent_id mismatch");
    }
    if (!subPub.startsWith("ed25519:")) {
        return fail("Invalid subagent_public_key");
    }

    const issuedMs = Date.parse(String(pointer?.issued_at ?? ""));
    const expiresMs = Date.parse(expStr);
    if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
        return fail("Invalid issued_at or expires_at timestamp");
    }
    const nowMs = opts.nowMs ?? Date.now();
    if (expiresMs <= nowMs) {
        return fail("Ephemeral pointer expired");
    }

    const maxTtl = opts.maxTtlSeconds ?? MAX_EPHEMERAL_TTL_SECONDS;
    const ttlSec = (expiresMs - issuedMs) / 1000;
    const declTtl = pointer?.ttl_seconds;
    if (
        ttlSec <= 0 ||
        ttlSec > maxTtl ||
        (typeof declTtl === "number" && (declTtl <= 0 || declTtl > maxTtl))
    ) {
        return fail(`Ephemeral pointer TTL exceeds maximum (${maxTtl}s)`);
    }

    if (opts.parentCapabilities) {
        const allowed = new Set(opts.parentCapabilities);
        if (!allowed.has("*") && caps.some((c) => !allowed.has(c))) {
            return fail("Privilege escalation: subagent capabilities exceed parent capabilities");
        }
    }
    if (
        opts.requiredCapability &&
        !caps.includes(opts.requiredCapability) &&
        !caps.includes("*")
    ) {
        return fail(`Required capability '${opts.requiredCapability}' missing`);
    }

    const sigB64 = String(pointer?.signature ?? "");
    if (!sigB64) {
        return fail("Missing signature");
    }

    const unsigned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(pointer)) {
        if (k !== "signature") unsigned[k] = v;
    }

    const ok = await verifySignature(parentPublicKey, sigB64, canonicalize(unsigned));
    if (!ok) {
        return fail("Signature verification failed");
    }

    const cdt = pointer?.delegation_token;
    if (cdt && typeof cdt === "object") {
        const cdtRes = await verifyDelegationChain({
            cdtChain: [cdt as Record<string, unknown>],
            requiredCapability: opts.requiredCapability,
            trustedPublicKeys: { [parentId]: parentPublicKey },
        });
        if (!cdtRes.valid) {
            return fail(`CDT delegation invalid: ${cdtRes.error || "verification failed"}`);
        }
        if (cdt.delegate_public_key && cdt.delegate_public_key !== subPub) {
            return fail("CDT delegate_public_key does not match subagent_public_key");
        }
    }

    return {
        valid: true,
        parent_agent_id: parentId,
        subagent_id: subId,
        subagent_public_key: subPub,
        capabilities: caps,
        expires_at: expStr,
        reason: "ok",
    };
}

export interface ResolveEphemeralPointerOptions {
    allowLocalhost?: boolean;
    requireDnssec?: boolean;
    expectedSubagentId?: string;
    requiredCapability?: string;
    maxTtlSeconds?: number;
}

export async function resolveEphemeralPointer(
    pointer: Record<string, any>,
    opts: ResolveEphemeralPointerOptions = {}
): Promise<EphemeralVerifyResult> {
    const parentId = String(pointer?.parent_agent_id ?? "").trim();
    const subId = String(pointer?.subagent_id ?? "");
    const subPub = String(pointer?.subagent_public_key ?? "");
    const caps: string[] = Array.isArray(pointer?.capabilities) ? pointer.capabilities : [];
    const expStr = String(pointer?.expires_at ?? "");

    if (!parentId) {
        return {
            valid: false,
            parent_agent_id: "",
            subagent_id: subId,
            subagent_public_key: subPub,
            capabilities: caps,
            expires_at: expStr,
            reason: "Missing parent_agent_id",
        };
    }

    const parentRes = await verify(parentId, opts.allowLocalhost ?? false);
    if (!parentRes.valid || !parentRes.document) {
        return {
            valid: false,
            parent_agent_id: parentId,
            subagent_id: subId,
            subagent_public_key: subPub,
            capabilities: caps,
            expires_at: expStr,
            reason: `Parent verification failed: ${parentRes.reason || "invalid parent"}`,
        };
    }

    const doc: any = parentRes.document;
    const parentPub =
        doc.public_key || doc.identity?.keys?.[0]?.public_key || "";
    const parentCaps: string[] | undefined =
        doc.capabilities || doc.policy?.capabilities;

    return verifyEphemeralPointer(pointer, parentPub, {
        parentCapabilities: parentCaps,
        parentRevoked: false,
        requireDnssec: opts.requireDnssec ?? true,
        parentDnssecVerified: Boolean(parentRes.dnssec_verified),
        expectedSubagentId: opts.expectedSubagentId,
        requiredCapability: opts.requiredCapability,
        maxTtlSeconds: opts.maxTtlSeconds,
    });
}

