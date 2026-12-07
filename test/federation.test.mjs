import test from "node:test";
import assert from "node:assert/strict";
import {
    canonicalize,
    signThirdPartyAttestation,
    verifyFederatedAttestation,
    verifyThirdPartyAttestation,
} from "../dist/esm/index.js";

async function genKeyPair() {
    const kp = await globalThis.crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
    const pubStr = "ed25519:" + Buffer.from(rawPub).toString("base64");
    return { privateKey: kp.privateKey, publicKey: pubStr };
}

async function signJcs(obj, privateKey) {
    const data = new TextEncoder().encode(canonicalize(obj));
    const sig = await globalThis.crypto.subtle.sign("Ed25519", privateKey, data);
    return { ...obj, signature: Buffer.from(sig).toString("base64") };
}

test("CREDUENT-005 2-hop Root -> Node -> Agent verification", async () => {
    const rootKp = await genKeyPair();
    const nodeKp = await genKeyPair();
    const agentKp = await genKeyPair();
    const future = new Date(Date.now() + 86_400_000).toISOString();
    const past = new Date(Date.now() - 86_400_000).toISOString();

    const rootAtt = await signJcs(
        {
            version: "1.0",
            registry_id: "creduent://acme/registry",
            issuer: "creduent://creduent/registry",
            role: "node",
            level: "trusted",
            public_key: nodeKp.publicKey,
            endpoint: "https://registry.acme.com",
            namespaces: ["acme.com", "acme"],
            expires_at: future,
        },
        rootKp.privateKey
    );

    const nodeMeta = {
        version: "1.0",
        registry_id: "creduent://acme/registry",
        role: "node",
        public_key: nodeKp.publicKey,
        endpoint: "https://registry.acme.com",
        root_attestation: rootAtt,
    };

    const agentAtt = await signJcs(
        {
            agent_id: "creduent://acme.com/worker",
            issuer: "creduent://acme/registry",
            level: "trusted",
            public_key: agentKp.publicKey,
            expires_at: future,
        },
        nodeKp.privateKey
    );

    const ok = await verifyFederatedAttestation({
        agentAttestation: agentAtt,
        nodeMetadata: nodeMeta,
        rootPublicKey: rootKp.publicKey,
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.trust_mode, "federated_root");

    // Namespace mismatch rejected
    const badNs = await signJcs(
        {
            agent_id: "creduent://evil.com/worker",
            issuer: "creduent://acme/registry",
            level: "trusted",
            public_key: agentKp.publicKey,
            expires_at: future,
        },
        nodeKp.privateKey
    );
    const nsRes = await verifyFederatedAttestation({
        agentAttestation: badNs,
        nodeMetadata: nodeMeta,
        rootPublicKey: rootKp.publicKey,
    });
    assert.equal(nsRes.valid, false);

    // Expired agent attestation rejected
    const expAtt = await signJcs(
        {
            agent_id: "creduent://acme.com/worker",
            issuer: "creduent://acme/registry",
            level: "trusted",
            public_key: agentKp.publicKey,
            expires_at: past,
        },
        nodeKp.privateKey
    );
    const expRes = await verifyFederatedAttestation({
        agentAttestation: expAtt,
        nodeMetadata: nodeMeta,
        rootPublicKey: rootKp.publicKey,
    });
    assert.equal(expRes.valid, false);

    // Explicit Allowlist (Option C)
    const allowRes = await verifyFederatedAttestation({
        agentAttestation: agentAtt,
        nodeMetadata: nodeMeta,
        trustedNodeKeys: [nodeKp.publicKey],
    });
    assert.equal(allowRes.valid, true);
    assert.equal(allowRes.trust_mode, "allowlist");
});

test("CREDUENT-005 third-party endorsement sign and verify", async () => {
    const kp = await globalThis.crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
    const pubStr = "ed25519:" + Buffer.from(rawPub).toString("base64");
    const pkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey("pkcs8", kp.privateKey));
    const pem =
        "-----BEGIN PRIVATE KEY-----\n" +
        Buffer.from(pkcs8).toString("base64") +
        "\n-----END PRIVATE KEY-----";

    const endorsement = await signThirdPartyAttestation({
        agentId: "creduent://acme.com/worker",
        attesterId: "creduent://auditor.sec/verifier",
        attesterPrivateKeyPem: pem,
        attesterPublicKey: pubStr,
        claimType: "security_audit",
        claims: { owasp_aisvs: "pass" },
        evidenceUrl: "https://auditor.sec/reports/acme.json",
    });

    const ok = await verifyThirdPartyAttestation({
        endorsement,
        expectedAgentId: "creduent://acme.com/worker",
        requiredClaimType: "security_audit",
        trustedAttesterKeys: [pubStr],
    });
    assert.equal(ok.valid, true);

    const wrongClaim = await verifyThirdPartyAttestation({
        endorsement,
        requiredClaimType: "compliance",
    });
    assert.equal(wrongClaim.valid, false);

    const tampered = { ...endorsement, claims: { owasp_aisvs: "bypassed" } };
    const badSig = await verifyThirdPartyAttestation({ endorsement: tampered });
    assert.equal(badSig.valid, false);
});

