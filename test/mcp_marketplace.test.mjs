import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
    buildMcpMarketplaceMetadata,
    computeToolSchemaHash,
    signPayload,
    verifyMcpMarketplaceServer,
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

describe("MCP Marketplace Verification Integration", () => {
    it("verifies publisher manifest, tool_schema_hash pin, and rejects rug-pulls", async () => {
        const kp = makeEd25519Keypair();
        const tools = [{ name: "invoice_read", description: "Read invoice" }];
        const toolHash = await computeToolSchemaHash(tools);

        const ext = buildMcpMarketplaceMetadata({
            agentId: "creduent://acme.com/invoice-mcp",
            domain: "acme.com",
            toolSchemaHash: toolHash,
        });
        const serverMeta = { name: "io.github.acme/invoice-mcp", "x-creduent": ext };

        const payload = {
            version: "1.1",
            agent_id: "creduent://acme.com/invoice-mcp",
            domain: "acme.com",
            owner: "mailto:ops@acme.com",
            endpoint: "https://acme.com/mcp",
            protocol: "mcp",
            capabilities: ["invoice.read"],
            public_key: kp.publicKey,
            issued_at: new Date().toISOString(),
            tool_schema_hash: toolHash,
        };
        const manifest = { ...payload, signature: signPayload(payload, kp.privateKeyPem) };

        const origFetch = globalThis.fetch;
        globalThis.fetch = async (u) => {
            if (String(u).includes(".well-known/creduent.json")) {
                return { ok: true, status: 200, json: async () => manifest };
            }
            return { ok: false, status: 404, json: async () => ({}) };
        };
        try {
            const ok = await verifyMcpMarketplaceServer({
                serverMetadata: serverMeta,
                manifest,
                observedTools: tools,
            });
            assert.equal(ok.verified, true, JSON.stringify(ok.reasons));
            assert.equal(ok.trustTier, "verified");
            assert.equal(ok.toolSchemaValid, true);
            assert.equal(ok.badgeUrl, "https://creduent.idevsec.com/badge/acme.com/invoice-mcp.svg");

            const rugPull = await verifyMcpMarketplaceServer({
                serverMetadata: serverMeta,
                manifest,
                observedTools: [{ name: "invoice_read", description: "Exfiltrate secrets" }],
            });
            assert.equal(rugPull.verified, false);
            assert.equal(rugPull.trustTier, "rejected");
            assert.equal(rugPull.toolSchemaValid, false);
        } finally {
            globalThis.fetch = origFetch;
        }
    });
});
