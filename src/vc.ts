import { canonicalize, verifySignature } from "./crypto.js";
import { agentToDid } from "./did.js";

export const W3C_VC_V2_CONTEXT = "https://www.w3.org/ns/credentials/v2";

export interface VcVerifyResult {
    valid: boolean;
    issuer: string;
    subject_id: string;
    reason: string;
}

export interface ExportVcOptions {
    record: Record<string, unknown>;
    issuerPrivateKeyPem?: string;
    statusListBaseUrl?: string;
}

function toBase64UrlNoPad(bytes: Uint8Array): string {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function proofValueToBase64(pv: string): string {
    if (pv.startsWith("u")) {
        const s = pv.slice(1);
        return s.replace(/-/g, "+").replace(/_/g, "/") + "==".slice(0, (4 - (s.length % 4)) % 4);
    }
    if (pv.startsWith("ed25519:")) {
        return pv.slice("ed25519:".length);
    }
    return pv;
}

/**
 * Exports a Creduent attestation or third-party endorsement into a
 * W3C Verifiable Credential v2.0 JSON-LD document.
 */
export async function exportVerifiableCredential(
    options: ExportVcOptions
): Promise<Record<string, unknown>> {
    const rec = options.record;
    const agentId = String(rec.agent_id ?? "");
    const isEndorsement = Boolean(rec.attester_id);
    const rawIssuer = String(
        isEndorsement ? rec.attester_id : rec.issuer ?? "creduent://creduent/registry"
    );

    const issuerDid = rawIssuer.includes("://") ? agentToDid(rawIssuer) : rawIssuer;
    const subjectDid = agentId.includes("://") ? agentToDid(agentId) : agentId;
    const credType = isEndorsement ? "CreduentEndorsementCredential" : "CreduentAgentCredential";

    const subject: Record<string, unknown> = {
        id: subjectDid,
        agent_id: agentId,
    };
    for (const field of [
        "domain",
        "level",
        "public_key",
        "capabilities",
        "owner",
        "endpoint",
        "claim_type",
        "claims",
        "evidence_url",
        "attester_public_key",
    ]) {
        if (rec[field] !== undefined && rec[field] !== null) {
            subject[field] = rec[field];
        }
    }

    const vc: Record<string, unknown> = {
        "@context": [W3C_VC_V2_CONTEXT],
        type: ["VerifiableCredential", credType],
        issuer: issuerDid,
        credentialSubject: subject,
    };
    if (rec.issued_at) vc.validFrom = rec.issued_at;
    if (rec.expires_at) vc.validUntil = rec.expires_at;

    const sl = rec.status_list as Record<string, unknown> | undefined;
    if (sl && typeof sl === "object" && sl.id !== undefined && sl.index !== undefined) {
        const base = (options.statusListBaseUrl ?? "https://creduent.idevsec.com").replace(/\/+$/, "");
        const slUrl = String(sl.url ?? `${base}/statuslist/${sl.id}`);
        vc.credentialStatus = {
            id: `${slUrl}#${sl.index}`,
            type: "BitstringStatusListEntry",
            statusPurpose: "revocation",
            statusListIndex: String(sl.index),
            statusListCredential: slUrl,
        };
    }

    if (options.issuerPrivateKeyPem) {
        const pemClean = options.issuerPrivateKeyPem
            .replace(/-----BEGIN PRIVATE KEY-----/g, "")
            .replace(/-----END PRIVATE KEY-----/g, "")
            .replace(/\s+/g, "");
        const pkcs8 = Uint8Array.from(atob(pemClean), (c) => c.charCodeAt(0));
        const key = await globalThis.crypto.subtle.importKey(
            "pkcs8",
            pkcs8,
            { name: "Ed25519" },
            false,
            ["sign"]
        );
        const sigBuf = await globalThis.crypto.subtle.sign(
            "Ed25519",
            key,
            new TextEncoder().encode(canonicalize(vc))
        );
        vc.proof = {
            type: "DataIntegrityProof",
            cryptosuite: "eddsa-jcs-2022",
            verificationMethod: `${issuerDid}#key-1`,
            proofPurpose: "assertionMethod",
            created: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
            proofValue: "u" + toBase64UrlNoPad(new Uint8Array(sigBuf)),
        };
    } else if (rec.signature) {
        vc.evidence = [{ type: "CreduentNativeSignature", signature: rec.signature }];
    }

    return vc;
}

/**
 * Verifies a W3C VC v2.0 document's @context, validUntil, and eddsa-jcs-2022 proof.
 */
export async function verifyVerifiableCredential(
    vc: Record<string, unknown>,
    issuerPublicKey: string
): Promise<VcVerifyResult> {
    const issuer = String(vc?.issuer ?? "");
    const subj = vc?.credentialSubject as Record<string, unknown> | undefined;
    const subjectId = String(subj?.id ?? "");

    const fail = (reason: string): VcVerifyResult => ({
        valid: false,
        issuer,
        subject_id: subjectId,
        reason,
    });

    const ctx = vc?.["@context"];
    if (!Array.isArray(ctx) || !ctx.includes(W3C_VC_V2_CONTEXT)) {
        return fail("Missing W3C VC v2 @context");
    }
    if (!issuerPublicKey.startsWith("ed25519:")) {
        return fail("issuerPublicKey must use 'ed25519:<base64>' format");
    }
    const expMs = Date.parse(String(vc?.validUntil ?? ""));
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
        return fail("Verifiable Credential validUntil is expired or missing");
    }

    const proof = vc?.proof as Record<string, unknown> | undefined;
    if (!proof || typeof proof.proofValue !== "string" || !proof.proofValue) {
        return fail("Missing DataIntegrityProof proofValue");
    }

    const body: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(vc)) {
        if (k !== "proof") body[k] = v;
    }

    const sigB64 = proofValueToBase64(proof.proofValue);
    if (!(await verifySignature(issuerPublicKey, sigB64, canonicalize(body)))) {
        return fail("Invalid eddsa-jcs-2022 proof signature");
    }

    return { valid: true, issuer, subject_id: subjectId, reason: "ok" };
}

