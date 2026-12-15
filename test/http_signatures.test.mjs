import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
    computeContentDigest,
    signHttpRequest,
    verifyHttpRequest,
} from "../dist/esm/index.js";

function makeEd25519Keypair() {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const pubDer = publicKey.export({ type: "spki", format: "der" });
    const rawPub = pubDer.subarray(pubDer.length - 32);
    return {
        privateKeyPem: privPem,
        publicKey: `ed25519:${rawPub.toString("base64")}`,
    };
}

describe("CREDUENT-015 Wire-Level HTTP Message Signatures (RFC 9421)", () => {
    it("signs, verifies, enforces anti-replay, and detects tampered body/method", () => {
        const kp = makeEd25519Keypair();
        const keyid = "creduent://acme.com/orchestrator";
        const url = "https://mcp.acme.com/v1/tools";
        const body = '{"tool":"invoice.read","id":42}';

        const signedHeaders = signHttpRequest({
            method: "POST",
            url,
            privateKeyPem: kp.privateKeyPem,
            keyid,
            body,
            additionalComponents: ["x-creduent-cdt"],
            headers: { "X-Creduent-CDT": "cdt-token-123" },
        });

        assert.ok(signedHeaders["Content-Digest"]);
        assert.equal(signedHeaders["Content-Digest"], computeContentDigest(body));
        assert.ok(signedHeaders["Signature-Input"].includes(`keyid="${keyid}"`));

        const allHeaders = { ...signedHeaders, "X-Creduent-CDT": "cdt-token-123" };
        const seenNonces = new Set();

        const ok = verifyHttpRequest({
            method: "POST",
            url,
            headers: allHeaders,
            body,
            trustedPublicKeys: { [keyid]: kp.publicKey },
            seenNonces,
        });
        assert.equal(ok.valid, true);
        assert.equal(ok.keyid, keyid);
        assert.deepEqual(ok.coveredComponents, [
            "@method",
            "@target-uri",
            "content-digest",
            "x-creduent-cdt",
        ]);

        const replay = verifyHttpRequest({
            method: "POST",
            url,
            headers: allHeaders,
            body,
            trustedPublicKeys: { [keyid]: kp.publicKey },
            seenNonces,
        });
        assert.equal(replay.valid, false);
        assert.equal(replay.errorCode, "HTTP_SIG_REPLAY");

        const tampered = verifyHttpRequest({
            method: "POST",
            url,
            headers: allHeaders,
            body: '{"tool":"admin.delete"}',
            trustedPublicKeys: { [keyid]: kp.publicKey },
        });
        assert.equal(tampered.valid, false);
        assert.equal(tampered.errorCode, "HTTP_SIG_DIGEST_MISMATCH");

        const wrongMethod = verifyHttpRequest({
            method: "DELETE",
            url,
            headers: allHeaders,
            body,
            trustedPublicKeys: { [keyid]: kp.publicKey },
        });
        assert.equal(wrongMethod.valid, false);
        assert.equal(wrongMethod.errorCode, "HTTP_SIG_INVALID");
    });

    it("rejects expired timestamps and missing signature headers", () => {
        const kp = makeEd25519Keypair();
        const keyid = "creduent://acme.com/worker";
        const past = Math.floor(Date.now() / 1000) - 600;
        const signed = signHttpRequest({
            method: "GET",
            url: "https://mcp.acme.com/v1/health",
            privateKeyPem: kp.privateKeyPem,
            keyid,
            created: past,
        });

        const expired = verifyHttpRequest({
            method: "GET",
            url: "https://mcp.acme.com/v1/health",
            headers: signed,
            trustedPublicKeys: { [keyid]: kp.publicKey },
        });
        assert.equal(expired.valid, false);
        assert.equal(expired.errorCode, "HTTP_SIG_EXPIRED");

        const missing = verifyHttpRequest({
            method: "GET",
            url: "https://mcp.acme.com/v1/health",
            headers: {},
            trustedPublicKeys: { [keyid]: kp.publicKey },
        });
        assert.equal(missing.valid, false);
        assert.equal(missing.errorCode, "HTTP_SIG_MISSING");
    });
});
