import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { W3C_VC_V2_CONTEXT, exportAgentFacts } from "../dist/esm/index.js";

test("exportAgentFacts projects NANDA, OASF, and W3C VC v2.0", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const spki = publicKey.export({ type: "spki", format: "der" });
    const pub = "ed25519:" + Buffer.from(spki.subarray(spki.length - 32)).toString("base64");
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

    const att = {
        agent_id: "creduent://acme.com/billing",
        level: "verified",
        public_key: pub,
        endpoint: "https://agents.acme.com/billing",
        protocol: "mcp",
        capabilities: ["invoice.read"],
        expires_at: "2027-01-01T00:00:00Z",
    };

    const nanda = await exportAgentFacts(att, { format: "nanda", privateKeyPem: privPem });
    assert.equal(nanda.schema, "nanda:AgentFacts/v1");
    assert.equal(nanda.did, "did:creduent:acme.com:billing");
    assert.ok(nanda.signature);

    const oasf = await exportAgentFacts(att, { format: "oasf" });
    assert.equal(oasf.schema_version, "0.7.0");
    assert.deepEqual(oasf.skills, [{ name: "invoice.read" }]);

    const vc = await exportAgentFacts(att, { format: "vc_v2", privateKeyPem: privPem });
    assert.deepEqual(vc["@context"], [W3C_VC_V2_CONTEXT]);
});

