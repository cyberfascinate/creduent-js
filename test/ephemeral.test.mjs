import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { createEphemeralPointer, verifyEphemeralPointer } from "../dist/esm/index.js";

function genEd25519() {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const spki = publicKey.export({ type: "spki", format: "der" });
    const rawPub = spki.subarray(spki.length - 32);
    return {
        pub: "ed25519:" + Buffer.from(rawPub).toString("base64"),
        privPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    };
}

test("CREDUENT-013 createEphemeralPointer and verifyEphemeralPointer invariants", async () => {
    const parent = genEd25519();
    const sub = genEd25519();

    const pointer = createEphemeralPointer({
        parentAgentId: "creduent://acme.com/orchestrator",
        parentPrivateKeyPem: parent.privPem,
        subagentPublicKey: sub.pub,
        capabilities: ["invoice.read"],
        ttlSeconds: 600,
    });

    const ok = await verifyEphemeralPointer(pointer, parent.pub, {
        parentCapabilities: ["invoice.read", "audit.log"],
        requiredCapability: "invoice.read",
    });
    assert.equal(ok.valid, true, ok.reason);
    assert.ok(ok.subagent_id.startsWith("creduent://acme.com/orchestrator#ephemeral:"));

    const esc = await verifyEphemeralPointer(pointer, parent.pub, {
        parentCapabilities: ["audit.log"],
    });
    assert.equal(esc.valid, false);

    const rev = await verifyEphemeralPointer(pointer, parent.pub, { parentRevoked: true });
    assert.equal(rev.valid, false);

    const dnsFail = await verifyEphemeralPointer(pointer, parent.pub, {
        requireDnssec: true,
        parentDnssecVerified: false,
    });
    assert.equal(dnsFail.valid, false);

    const dnsOk = await verifyEphemeralPointer(pointer, parent.pub, {
        requireDnssec: true,
        parentDnssecVerified: true,
    });
    assert.equal(dnsOk.valid, true);

    assert.throws(() =>
        createEphemeralPointer({
            parentAgentId: "creduent://acme.com/orchestrator",
            parentPrivateKeyPem: parent.privPem,
            subagentPublicKey: sub.pub,
            capabilities: ["invoice.read"],
            ttlSeconds: 7200,
        })
    );
});

