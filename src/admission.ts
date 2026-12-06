import { AgentDocument } from "./types.js";
import { verify, verifyToolSchemaPin } from "./verify.js";
import { verifyDelegationChain } from "./delegation.js";
import { defaultProvenanceGuard, ReversibilityClass, ToolMetadata } from "./provenance.js";

export type AdmissionDecision = "allow" | "require_approval" | "deny";

export interface AdmissionRequest {
    /** Canonical agent URI, URL, domain, or pre-loaded AgentDocument. */
    agent: string | AgentDocument;
    /** Optional tool metadata evaluated by ProvenanceGuard. */
    toolMetadata?: ToolMetadata | null;
    /** Registry or policy source URI asserting the tool reversibility class. */
    provenanceSource?: string;
    /** Whether the tool reversibility class is bound to a verified Creduent policy. */
    isRegistryBound?: boolean;
    /** Optional observed MCP/agent tool list to check against tool_schema_hash. */
    observedTools?: unknown[];
    /** Require tool_schema_hash pinning even if omitted from document. */
    requireToolSchemaPin?: boolean;
    /** Require DNSSEC RRSIG verification to pass. */
    requireDnssec?: boolean;
    /** Require human/policy approval for EXTERNALLY_REVERSIBLE actions in addition to IRREVERSIBLE. */
    requireApprovalForExternal?: boolean;
    /** Optional Creduent Delegation Token (CDT) chain parameters (CREDUENT-007). */
    delegation?: {
        cdtChain: Array<Record<string, unknown>>;
        targetAction?: string;
        requiredCapability?: string;
        popSignature?: string;
        popTimestamp?: string;
        httpMethod?: string;
        uriPath?: string;
        trustedPublicKeys?: Record<string, string>;
        maxChainDepth?: number;
        maxClockSkewSeconds?: number;
    };
}

export interface AdmissionResult {
    decision: AdmissionDecision;
    reasons: string[];
    reversibility: string;
    identity_valid: boolean;
    delegation_valid?: boolean;
    tool_schema_valid?: boolean;
}

/**
 * Deterministic single-call Policy Enforcement Point combining cryptographic identity,
 * DNSSEC posture, tool-schema hash pinning, CDT delegation, and ProvenanceGuard reversibility.
 */
export async function evaluateAdmission(req: AdmissionRequest): Promise<AdmissionResult> {
    const reasons: string[] = [];

    const verifyRes = await verify(req.agent);
    if (!verifyRes.valid) {
        return {
            decision: "deny",
            reasons: [`Identity verification failed: ${verifyRes.reason || "invalid"}`],
            reversibility: ReversibilityClass.IRREVERSIBLE,
            identity_valid: false,
        };
    }

    if (req.requireDnssec && !verifyRes.dnssec_verified) {
        return {
            decision: "deny",
            reasons: ["DNSSEC verification required but not present"],
            reversibility: ReversibilityClass.IRREVERSIBLE,
            identity_valid: true,
        };
    }

    let toolSchemaValid: boolean | undefined;
    const hasPinnedSchema = Boolean(verifyRes.tool_schema_hash);
    if (req.observedTools !== undefined && (hasPinnedSchema || req.requireToolSchemaPin)) {
        const pinRes = await verifyToolSchemaPin(verifyRes.document!, req.observedTools);
        toolSchemaValid = pinRes.valid;
        if (!pinRes.valid) {
            return {
                decision: "deny",
                reasons: [pinRes.reason || "Tool schema pin verification failed"],
                reversibility: ReversibilityClass.IRREVERSIBLE,
                identity_valid: true,
                tool_schema_valid: false,
            };
        }
        reasons.push("Tool schema pin verified");
    }

    let delegationValid: boolean | undefined;
    if (req.delegation) {
        const delRes = await verifyDelegationChain(req.delegation);
        delegationValid = delRes.valid;
        if (!delRes.valid) {
            return {
                decision: "deny",
                reasons: [`Delegation verification failed: ${delRes.error || delRes.errorCode || "invalid"}`],
                reversibility: ReversibilityClass.IRREVERSIBLE,
                identity_valid: true,
                ...(toolSchemaValid !== undefined ? { tool_schema_valid: toolSchemaValid } : {}),
                delegation_valid: false,
            };
        }
        reasons.push("Delegation chain and PoP verified");
    }

    const reversibility = defaultProvenanceGuard.normalize(
        req.toolMetadata,
        req.provenanceSource,
        req.isRegistryBound ?? false
    );

    if (
        reversibility === ReversibilityClass.IRREVERSIBLE ||
        (req.requireApprovalForExternal && reversibility === ReversibilityClass.EXTERNALLY_REVERSIBLE)
    ) {
        reasons.push(`Action classified as '${reversibility}' requires approval`);
        return {
            decision: "require_approval",
            reasons,
            reversibility,
            identity_valid: true,
            ...(toolSchemaValid !== undefined ? { tool_schema_valid: toolSchemaValid } : {}),
            ...(delegationValid !== undefined ? { delegation_valid: delegationValid } : {}),
        };
    }

    reasons.push(`Admitted under '${reversibility}' reversibility posture`);
    return {
        decision: "allow",
        reasons,
        reversibility,
        identity_valid: true,
        ...(toolSchemaValid !== undefined ? { tool_schema_valid: toolSchemaValid } : {}),
        ...(delegationValid !== undefined ? { delegation_valid: delegationValid } : {}),
    };
}
