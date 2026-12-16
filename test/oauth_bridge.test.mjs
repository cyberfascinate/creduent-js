import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
    buildTokenExchangeRequest,
    exportCimdMetadata,
    issueEnterpriseJwt,
    verifyEnterpriseJwt,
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

describe("CREDUENT-016 RFC 8693 Token Exchange Bridge & CIMD", () => {
    it("issues/verifies EdDSA enterprise JWT with nested act claim and exports CIMD", () => {
        const kp = makeEd25519Keypair();
        const req = buildTokenExchangeRequest({
            subjectToken: "cdt-token-123",
            audience: "https://api.enterprise.internal",
            scope: ["invoice.read", "audit.log"],
        });
        assert.equal(req.grant_type, "urn:ietf:params:oauth:grant-type:token-exchange");
        assert.equal(req.scope, "invoice.read audit.log");

        const jwt = issueEnterpriseJwt({
            issuer: "https://creduent.idevsec.com",
            subject: "mailto:alice@acme.com",
            audience: "https://api.enterprise.internal",
            scopes: ["invoice.read", "audit.log"],
            privateKeyPem: kp.privateKeyPem,
            kid: "creduent://acme.com/bridge",
            actorChain: [
                "creduent://acme.com/orchestrator",
                "creduent://acme.com/subagent",
            ],
        });

        const res = verifyEnterpriseJwt({
            token: jwt,
            publicKey: kp.publicKey,
            audience: "https://api.enterprise.internal",
            issuer: "https://creduent.idevsec.com",
        });
        assert.equal(res.valid, true);
        assert.equal(res.subject, "mailto:alice@acme.com");
        assert.deepEqual(res.scopes, ["invoice.read", "audit.log"]);
        assert.deepEqual(res.actorChain, [
            "creduent://acme.com/orchestrator",
            "creduent://acme.com/subagent",
        ]);

        const badAud = verifyEnterpriseJwt({
            token: jwt,
            publicKey: kp.publicKey,
            audience: "https://wrong.internal",
        });
        assert.equal(badAud.valid, false);
        assert.equal(badAud.errorCode, "JWT_AUDIENCE_MISMATCH");

        const cimd = exportCimdMetadata({
            creduentUri: "creduent://acme.com/orchestrator",
            clientId: "https://acme.com/.well-known/creduent-oauth.json",
            clientName: "Acme Orchestrator",
            publicKey: kp.publicKey,
            redirectUris: ["https://acme.com/oauth/callback"],
            scopes: ["invoice.read"],
        });
        assert.equal(cimd.token_endpoint_auth_method, "private_key_jwt");
        assert.equal(cimd.jwks.keys[0].kty, "OKP");
        assert.equal(cimd.jwks.keys[0].crv, "Ed25519");
    });
});
