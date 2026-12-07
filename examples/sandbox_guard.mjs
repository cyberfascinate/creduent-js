/**
 * Host-side Code-Execution Sandbox Guard example using @idevsec/creduent (v2.5.0).
 *
 * Demonstrates enforcing identity verification, CDT delegation + Proof-of-Possession (PoP),
 * and deterministic admission gating around agent-generated sandbox code.
 */

import { generateKeyPairSync } from "node:crypto";
import {
    canonicalize,
    evaluateAdmission,
    signDelegation,
    signPopHeader,
    verify,
} from "../dist/esm/index.js";
import { sign } from "node:crypto";

function genEd25519() {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pubDer = publicKey.export({ type: "spki", format: "der" });
    const rawPub = pubDer.subarray(pubDer.length - 32);
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" });
    return {
        pubStr: `ed25519:${rawPub.toString("base64")}`,
        privKey: privateKey,
        privPem,
    };
}

function signDoc(doc, privKey) {
    const copy = { ...doc };
    delete copy.signature;
    const canonical = canonicalize(copy);
    const sig = sign(null, Buffer.from(canonical, "utf8"), privKey);
    return { ...copy, signature: sig.toString("base64") };
}

async function main() {
    const root = genEd25519();
    const worker = genEd25519();

    const workerManifest = signDoc(
        {
            version: "1.0",
            agent_id: "creduent://example.com/sandbox-worker",
            owner: "https://example.com",
            public_key: worker.pubStr,
            endpoint: "https://example.com/sandbox",
            capabilities: ["http_fetch", "write_report"],
            protocol: "mcp",
        },
        worker.privKey
    );

    const v = await verify(workerManifest, "creduent://example.com/sandbox-worker");
    if (!v.valid) throw new Error(v.reason || "verify failed");

    const cdt = signDelegation({
        delegatorPrivateKeyPem: root.privPem,
        delegatorUri: "creduent://example.com/orchestrator",
        delegateUri: "creduent://example.com/sandbox-worker",
        delegatePublicKey: worker.pubStr,
        constraints: {
            allowed_capabilities: ["http_fetch"],
            allowed_actions: ["fetch_public_api"],
        },
        ttlSeconds: 300,
    });

    const { popSignature, timestamp: popTimestamp } = signPopHeader({
        delegatePrivateKeyPem: worker.privPem,
        httpMethod: "GET",
        uriPath: "/v1/docs",
        tokenId: String(cdt.token_id),
    });

    const allowRes = await evaluateAdmission({
        agent: workerManifest,
        toolMetadata: { name: "fetch_public_api", reversibility_class: "read_only" },
        isRegistryBound: true,
        delegation: {
            cdtChain: [cdt],
            targetAction: "fetch_public_api",
            requiredCapability: "http_fetch",
            popSignature,
            popTimestamp,
            httpMethod: "GET",
            uriPath: "/v1/docs",
            trustedPublicKeys: { "creduent://example.com/orchestrator": root.pubStr },
        },
    });
    if (allowRes.decision !== "allow") throw new Error(allowRes.reasons.join("; "));
    console.log("Sandbox outbound call decision:", allowRes.decision);

    const gateRes = await evaluateAdmission({
        agent: workerManifest,
        toolMetadata: { name: "drop_production_table", reversibility_class: "irreversible" },
        isRegistryBound: true,
    });
    if (gateRes.decision !== "require_approval") throw new Error("expected require_approval");
    console.log("Irreversible sandbox call decision:", gateRes.decision);
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
