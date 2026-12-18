export type PolicyEffect = "allow" | "deny" | "require_approval";

export interface PolicyRule {
    id: string;
    effect: PolicyEffect;
    actions: string[];
    allowedMethods?: string[];
    requiredCapabilities?: string[];
    maxReversibility?: "read-only" | "reversible" | "external-reversible" | "irreversible";
}

export interface AgentPolicyObject {
    policyId: string;
    version?: string;
    defaultEffect?: "allow" | "deny";
    requireHttpSignature?: boolean;
    requireDelegation?: boolean;
    minTrustLevel?: "unverified" | "verified" | "trusted";
    allowedNamespaces?: string[];
    deniedAgents?: string[];
    rules?: PolicyRule[];
}

export interface PolicyContext {
    agentId: string;
    action: string;
    method?: string;
    trustLevel?: "unverified" | "verified" | "trusted" | string;
    httpSignatureValid?: boolean;
    delegationValid?: boolean;
    effectiveCapabilities?: string[];
    reversibility?: "read-only" | "reversible" | "external-reversible" | "irreversible" | string;
}

export interface PolicyDecision {
    decision: PolicyEffect;
    reason: string;
    reasonCode: string;
    matchedRuleId?: string;
}

const TRUST_RANK: Record<string, number> = {
    unverified: 0,
    verified: 1,
    trusted: 2,
};

const REVERSIBILITY_RANK: Record<string, number> = {
    "read-only": 0,
    reversible: 1,
    "external-reversible": 2,
    irreversible: 3,
};

function extractNamespace(agentId: string): string {
    const rest = agentId.includes("://") ? agentId.split("://", 2)[1] : agentId;
    return rest.split("/", 1)[0].split("#", 1)[0].split("?", 1)[0].toLowerCase();
}

function namespaceMatches(ns: string, patterns: string[]): boolean {
    for (const pat of patterns) {
        const p = pat.trim().toLowerCase();
        if (p === "*" || p === ns) return true;
        if (p.startsWith("*.") && ns.endsWith(p.slice(1)) && ns.length > p.slice(1).length) {
            return true;
        }
    }
    return false;
}

function actionMatches(action: string, patterns: string[]): boolean {
    for (const pat of patterns) {
        if (pat === "*" || pat === action) return true;
        if (pat.endsWith("*") && action.startsWith(pat.slice(0, -1))) return true;
    }
    return false;
}

/**
 * Evaluate an AgentPolicyObject (APO) in-process per CREDUENT-014.
 */
export function evaluatePolicy(policy: AgentPolicyObject, context: PolicyContext): PolicyDecision {
    const deniedAgents = policy.deniedAgents ?? [];
    if (deniedAgents.includes(context.agentId)) {
        return {
            decision: "deny",
            reason: `Agent '${context.agentId}' is explicitly denied.`,
            reasonCode: "POLICY_AGENT_DENIED",
        };
    }

    if (policy.requireHttpSignature && !context.httpSignatureValid) {
        return {
            decision: "deny",
            reason: "Verified CREDUENT-015 HTTP message signature is required.",
            reasonCode: "POLICY_HTTP_SIG_REQUIRED",
        };
    }

    if (policy.requireDelegation && !context.delegationValid) {
        return {
            decision: "deny",
            reason: "Verified CREDUENT-007 delegation or consent grant is required.",
            reasonCode: "POLICY_DELEGATION_REQUIRED",
        };
    }

    const agentRank = TRUST_RANK[(context.trustLevel ?? "unverified").toLowerCase()] ?? -1;
    const minRank = TRUST_RANK[(policy.minTrustLevel ?? "unverified").toLowerCase()] ?? 99;
    if (agentRank < minRank) {
        return {
            decision: "deny",
            reason: `Trust level '${context.trustLevel ?? "unverified"}' below required '${policy.minTrustLevel}'.`,
            reasonCode: "POLICY_TRUST_LEVEL_INSUFFICIENT",
        };
    }

    const allowedNamespaces = policy.allowedNamespaces ?? [];
    if (allowedNamespaces.length > 0) {
        const ns = extractNamespace(context.agentId);
        if (!namespaceMatches(ns, allowedNamespaces)) {
            return {
                decision: "deny",
                reason: `Namespace '${ns}' is not in allowedNamespaces.`,
                reasonCode: "POLICY_NAMESPACE_DENIED",
            };
        }
    }

    const reqMethod = (context.method ?? "POST").toUpperCase();
    const capSet = new Set(context.effectiveCapabilities ?? []);
    const ctxRevRank = REVERSIBILITY_RANK[(context.reversibility ?? "read-only").toLowerCase()] ?? 3;

    for (const rule of policy.rules ?? []) {
        if (!actionMatches(context.action, rule.actions)) continue;
        if (rule.allowedMethods && rule.allowedMethods.length > 0) {
            const upperMethods = rule.allowedMethods.map((m) => m.toUpperCase());
            if (!upperMethods.includes(reqMethod)) continue;
        }

        if (rule.requiredCapabilities && rule.requiredCapabilities.length > 0) {
            const missing = rule.requiredCapabilities.filter((c) => !capSet.has(c));
            if (missing.length > 0) {
                return {
                    decision: "deny",
                    reason: `Missing required capabilities: ${missing.join(", ")}.`,
                    reasonCode: "POLICY_CAPABILITY_MISSING",
                    matchedRuleId: rule.id,
                };
            }
        }

        if (rule.maxReversibility !== undefined) {
            const maxRank = REVERSIBILITY_RANK[rule.maxReversibility.toLowerCase()] ?? -1;
            if (ctxRevRank > maxRank) {
                return {
                    decision: "deny",
                    reason: `Reversibility '${context.reversibility}' exceeds rule ceiling '${rule.maxReversibility}'.`,
                    reasonCode: "POLICY_REVERSIBILITY_EXCEEDED",
                    matchedRuleId: rule.id,
                };
            }
        }

        return {
            decision: rule.effect,
            reason: `Matched rule '${rule.id}'.`,
            reasonCode: `POLICY_RULE_${rule.effect.toUpperCase()}`,
            matchedRuleId: rule.id,
        };
    }

    if (policy.defaultEffect === "allow") {
        return {
            decision: "allow",
            reason: "No rule matched; defaultEffect is allow.",
            reasonCode: "POLICY_DEFAULT_ALLOW",
        };
    }
    return {
        decision: "deny",
        reason: "No rule matched; defaultEffect is deny.",
        reasonCode: "POLICY_DEFAULT_DENY",
    };
}
