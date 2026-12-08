import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { discoverAgents } from "../dist/esm/index.js";

test("discoverAgents blocks SSRF targets", async () => {
    await assert.rejects(() =>
        discoverAgents({ capability: "invoice.read", registryUrl: "http://127.0.0.1:8000" })
    );
    await assert.rejects(() =>
        discoverAgents({ capability: "invoice.read", registryUrl: "https://169.254.169.254" })
    );
});

test("CREDUENT-012 discoverAgents sends least-disclosure query and PoP headers", async () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

    const originalFetch = globalThis.fetch;
    let capturedUrl = "";
    let capturedHeaders = {};
    globalThis.fetch = async (url, init) => {
        capturedUrl = String(url);
        capturedHeaders = init?.headers || {};
        return new Response(
            JSON.stringify({
                agents: [
                    {
                        agent_id: "creduent://acme.com/billing",
                        did: "did:creduent:acme.com:billing",
                        matched_capability: "invoice.read",
                        trust_level: "verified",
                        protocol: "mcp",
                        endpoint: "https://agents.acme.com/billing",
                        public_key: "ed25519:abc",
                        visibility: "fleet",
                        registry_id: "creduent://acme.com/registry",
                    },
                ],
                count: 1,
                disclosure: "minimal",
                federated_nodes: [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
        );
    };

    try {
        const res = await discoverAgents({
            capability: "invoice.read",
            registryUrl: "https://creduent.idevsec.com",
            protocol: "mcp",
            federated: true,
            agentId: "creduent://acme.com/caller",
            privateKeyPem: privPem,
        });
        assert.equal(res.count, 1);
        assert.equal(res.disclosure, "minimal");
        assert.equal(res.agents[0].matched_capability, "invoice.read");
        assert.ok(capturedUrl.includes("capability=invoice.read"));
        assert.ok(capturedUrl.includes("protocol=mcp"));
        assert.ok(capturedUrl.includes("federated=true"));
        assert.equal(capturedHeaders["X-Creduent-Agent"], "creduent://acme.com/caller");
        assert.ok(capturedHeaders["X-Creduent-PoP"]);
        assert.ok(capturedHeaders["X-Creduent-PoP-Timestamp"]);
    } finally {
        globalThis.fetch = originalFetch;
    }
});

