import test from "node:test";
import assert from "node:assert/strict";
import { canonicalize, encodeStatusList, checkStatusList } from "../dist/esm/index.js";

test("CREDUENT-010 encodeStatusList and checkStatusList O(1) verification", async () => {
    const kp = await globalThis.crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
    const pub = "ed25519:" + Buffer.from(rawPub).toString("base64");

    const encoded = await encodeStatusList([7, 42, 1337]);
    const future = new Date(Date.now() + 86_400_000).toISOString();
    const sl = {
        version: "1.0",
        id: "default",
        issuer: "creduent://creduent/registry",
        purpose: "revocation",
        encoding: "gzip+base64url",
        expires_at: future,
        encoded_list: encoded,
    };
    const sig = await globalThis.crypto.subtle.sign(
        "Ed25519",
        kp.privateKey,
        new TextEncoder().encode(canonicalize(sl))
    );
    sl.signature = Buffer.from(sig).toString("base64");

    assert.equal((await checkStatusList({ statusList: sl, index: 7, registryPublicKey: pub })).revoked, true);
    assert.equal((await checkStatusList({ statusList: sl, index: 42, registryPublicKey: pub })).revoked, true);
    assert.equal((await checkStatusList({ statusList: sl, index: 1337, registryPublicKey: pub })).revoked, true);

    const active = await checkStatusList({ statusList: sl, index: 43, registryPublicKey: pub });
    assert.equal(active.valid, true);
    assert.equal(active.revoked, false);

    // Tampered signature fails closed
    const bad = { ...sl, encoded_list: await encodeStatusList([]) };
    const badRes = await checkStatusList({ statusList: bad, index: 43, registryPublicKey: pub });
    assert.equal(badRes.valid, false);
    assert.equal(badRes.revoked, true);
});

