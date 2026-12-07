import test from "node:test";
import assert from "node:assert/strict";
import {
    W3C_VC_V2_CONTEXT,
    exportVerifiableCredential,
    signThirdPartyAttestation,
    verifyVerifiableCredential,
} from "../dist/esm/index.js";

async function genKeyPair() {
    const kp = await globalThis.crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
    const pub = "ed25519:" + Buffer.from(rawPub).toString("base64");
    const pkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey("pkcs8", kp.privateKey));
    const pem =
        "-----BEGIN PRIVATE KEY-----\n" +
        Buffer.from(pkcs8).toString("base64") +
        "\n-----END PRIVATE KEY-----";
    return { pem, pub };
}

test("CREDUENT-011 exportVerifiableCredential and verifyVerifiableCredential", async () => {
    const { pem, pub } = await genKeyPair();
    const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const future = new Date(Date.now() + 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z");

    const att = {
        agent_id: "creduent://acme.com/worker",
        issuer: "creduent://creduent/registry",
        level: "trusted",
        public_key: pub,
        status_list: { id: "default", index: 42 },
        issued_at: now,
        expires_at: future,
    };

    const vc = await exportVerifiableCredential({ record: att, issuerPrivateKeyPem: pem });
    assert.deepEqual(vc["@context"], [W3C_VC_V2_CONTEXT]);
    assert.equal(vc.issuer, "did:creduent:creduent:registry");
    assert.equal(vc.credentialSubject.id, "did:creduent:acme.com:worker");
    assert.equal(vc.credentialStatus.statusListIndex, "42");
    assert.equal(vc.proof.cryptosuite, "eddsa-jcs-2022");

    const ok = await verifyVerifiableCredential(vc, pub);
    assert.equal(ok.valid, true);

    const bad = { ...vc, issuer: "did:creduent:evil:registry" };
    assert.equal((await verifyVerifiableCredential(bad, pub)).valid, false);

    // Third-party endorsement VC export
    const end = await signThirdPartyAttestation({
        agentId: "creduent://acme.com/worker",
        attesterId: "creduent://auditor.sec/verifier",
        attesterPrivateKeyPem: pem,
        attesterPublicKey: pub,
        claimType: "security_audit",
        claims: { owasp: "pass" },
    });
    const vcEnd = await exportVerifiableCredential({ record: end, issuerPrivateKeyPem: pem });
    assert.equal(vcEnd.type.includes("CreduentEndorsementCredential"), true);
    assert.equal((await verifyVerifiableCredential(vcEnd, pub)).valid, true);
});

