import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
    createCloudflareWorkerHandler,
    signDelegation,
    signHttpRequest,
    signPopHeader,
    verifyGatewayRequest,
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

describe("Zero-Trust Gateway Middleware (Bifrost / MCP / Cloudflare Workers)", () => {
    it("enforces RFC 9421 + CDT + PoP + APO and dynamically scopes API keys", async () => {
        const orch = makeEd25519Keypair();
        const sub = makeEd25519Keypair();
        const orchUri = "creduent://acme.com/orchestrator";
        const subUri = "creduent://acme.com/subagent";
        const url = "https://gateway.acme.com/v1/tools";
        const body = '{"tool":"invoice.read"}';

        const cdt = signDelegation({
            delegatorPrivateKeyPem: orch.privateKeyPem,
            delegatorUri: orchUri,
            delegateUri: subUri,
            delegatePublicKey: sub.publicKey,
            constraints: { allowed_capabilities: ["invoice.read"], allowed_actions: ["invoice.read"] },
        });
        const pop = signPopHeader({
            delegatePrivateKeyPem: sub.privateKeyPem,
            httpMethod: "POST",
            uriPath: "/v1/tools",
            tokenId: cdt.token_id,
        });
        const sigHeaders = signHttpRequest({
            method: "POST",
            url,
            privateKeyPem: sub.privateKeyPem,
            keyid: subUri,
            body,
        });

        const policy = {
            policyId: "gw-1",
            requireHttpSignature: true,
            requireDelegation: true,
            minTrustLevel: "verified",
            allowedNamespaces: ["acme.com"],
            rules: [
                {
                    id: "allow-invoice",
                    effect: "allow",
                    actions: ["invoice.read"],
                    requiredCapabilities: ["invoice.read"],
                },
            ],
        };

        const headers = {
            ...sigHeaders,
            "X-Creduent-CDT": Buffer.from(JSON.stringify(cdt)).toString("base64"),
            "X-Creduent-PoP": pop.popSignature,
            "X-Creduent-PoP-Timestamp": pop.timestamp,
            "X-Creduent-Action": "invoice.read",
        };

        const trustedPublicKeys = { [orchUri]: orch.publicKey, [subUri]: sub.publicKey };
        const apiKeyBroker = (_agentId, caps) => (caps.includes("invoice.read") ? "sk-scoped-ro-123" : undefined);

        const res = await verifyGatewayRequest({
            method: "POST",
            url,
            headers,
            body,
            action: "invoice.read",
            policy,
            trustedPublicKeys,
            apiKeyBroker,
        });
        assert.equal(res.allowed, true);
        assert.equal(res.statusCode, 200);
        assert.equal(res.scopedApiKey, "sk-scoped-ro-123");
        assert.deepEqual(res.scopedCapabilities, ["invoice.read"]);

        let forwardedAuth = "";
        const worker = createCloudflareWorkerHandler(
            { policy, trustedPublicKeys, apiKeyBroker },
            async (req) => {
                forwardedAuth = req.headers.get("authorization") || "";
                return new Response("ok", { status: 200 });
            }
        );

        const workerRes = await worker(new Request(url, { method: "POST", headers, body }));
        assert.equal(workerRes.status, 200);
        assert.equal(forwardedAuth, "Bearer sk-scoped-ro-123");

        const unauthRes = await worker(new Request(url, { method: "POST", body }));
        assert.equal(unauthRes.status, 401);
    });
});
