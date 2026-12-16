import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { evaluatePolicy } from "../dist/esm/index.js";

const samplePolicy = {
    policyId: "gateway-apo-1",
    requireHttpSignature: true,
    requireDelegation: true,
    minTrustLevel: "verified",
    allowedNamespaces: ["acme.com", "*.partner.org"],
    deniedAgents: ["creduent://acme.com/rogue"],
    rules: [
        {
            id: "allow-invoice-read",
            effect: "allow",
            actions: ["invoice.read", "health.*"],
            allowedMethods: ["GET", "POST"],
            requiredCapabilities: ["invoice.read"],
            maxReversibility: "read-only",
        },
        {
            id: "approve-payment",
            effect: "require_approval",
            actions: ["payment.*"],
            allowedMethods: ["POST"],
            requiredCapabilities: ["payment.send"],
            maxReversibility: "external-reversible",
        },
    ],
};

describe("CREDUENT-014 In-Process Policy Enforcement (APO)", () => {
    it("evaluates allow, require_approval, and fail-closed gates", () => {
        const ok = evaluatePolicy(samplePolicy, {
            agentId: "creduent://acme.com/orchestrator",
            action: "invoice.read",
            method: "POST",
            trustLevel: "verified",
            httpSignatureValid: true,
            delegationValid: true,
            effectiveCapabilities: ["invoice.read"],
            reversibility: "read-only",
        });
        assert.equal(ok.decision, "allow");
        assert.equal(ok.matchedRuleId, "allow-invoice-read");

        const approval = evaluatePolicy(samplePolicy, {
            agentId: "creduent://sub.partner.org/worker",
            action: "payment.transfer",
            method: "POST",
            trustLevel: "trusted",
            httpSignatureValid: true,
            delegationValid: true,
            effectiveCapabilities: ["payment.send"],
            reversibility: "external-reversible",
        });
        assert.equal(approval.decision, "require_approval");
        assert.equal(approval.matchedRuleId, "approve-payment");

        const denied = evaluatePolicy(samplePolicy, {
            agentId: "creduent://acme.com/rogue",
            action: "invoice.read",
            trustLevel: "trusted",
            httpSignatureValid: true,
            delegationValid: true,
            effectiveCapabilities: ["invoice.read"],
        });
        assert.equal(denied.decision, "deny");
        assert.equal(denied.reasonCode, "POLICY_AGENT_DENIED");

        const missingCap = evaluatePolicy(samplePolicy, {
            agentId: "creduent://acme.com/orchestrator",
            action: "invoice.read",
            trustLevel: "verified",
            httpSignatureValid: true,
            delegationValid: true,
            effectiveCapabilities: [],
        });
        assert.equal(missingCap.decision, "deny");
        assert.equal(missingCap.reasonCode, "POLICY_CAPABILITY_MISSING");
    });
});
