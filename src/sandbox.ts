import { AdmissionDecision, AdmissionRequest, AdmissionResult, evaluateAdmission } from "./admission.js";
import { ReversibilityClass } from "./provenance.js";
import { AgentDocument } from "./types.js";
import { assertSafeTargetUrl, verify } from "./verify.js";

export interface SandboxCallRequest {
    agent: string | AgentDocument;
    expectedAgentId?: string;
    toolName: string;
    reversibilityClass?: string;
    outboundUrl?: string;
    observedTools?: unknown[];
    isRegistryBound?: boolean;
    requireDnssec?: boolean;
    delegation?: AdmissionRequest["delegation"];
}

export interface SandboxCallResult {
    decision: AdmissionDecision;
    ssrfSafe: boolean;
    safeUrl?: string;
    admission: AdmissionResult;
}

/**
 * Enforces identity, cross-namespace spoofing, SSRF URL safety, CDT delegation,
 * and deterministic admission gating for sandboxed code execution.
 */
export async function evaluateSandboxCall(req: SandboxCallRequest): Promise<SandboxCallResult> {
    if (req.expectedAgentId && typeof req.agent !== "string") {
        const v = await verify(req.agent, false);
        if (!v.valid || v.agent_id !== req.expectedAgentId) {
            const reason =
                v.reason ||
                `Cross-Namespace Spoofing Detected: '${v.agent_id}' !== '${req.expectedAgentId}'`;
            return {
                decision: "deny",
                ssrfSafe: req.outboundUrl === undefined,
                admission: {
                    decision: "deny",
                    identity_valid: false,
                    tool_schema_valid: false,
                    delegation_valid: false,
                    reversibility: ReversibilityClass.IRREVERSIBLE,
                    reasons: [reason],
                },
            };
        }
    }

    let safeUrl: string | undefined;
    if (req.outboundUrl !== undefined) {
        try {
            assertSafeTargetUrl(req.outboundUrl, false);
            safeUrl = req.outboundUrl;
        } catch (err: any) {
            return {
                decision: "deny",
                ssrfSafe: false,
                admission: {
                    decision: "deny",
                    identity_valid: true,
                    tool_schema_valid: true,
                    delegation_valid: true,
                    reversibility: ReversibilityClass.IRREVERSIBLE,
                    reasons: [err?.message || String(err)],
                },
            };
        }
    }

    const admission = await evaluateAdmission({
        agent: req.agent,
        toolMetadata: {
            name: req.toolName,
            reversibility_class: req.reversibilityClass || "irreversible",
        },
        isRegistryBound: req.isRegistryBound,
        observedTools: req.observedTools,
        requireDnssec: req.requireDnssec,
        delegation: req.delegation,
    });

    return {
        decision: admission.decision,
        ssrfSafe: true,
        safeUrl,
        admission,
    };
}
