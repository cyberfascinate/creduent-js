import { AgentDocument } from "../types.js";
import { verify, verifyToolSchemaPin } from "../verify.js";

export interface McpMarketplaceExtension {
    agent_id: string;
    domain: string;
    well_known_url: string;
    badge_url: string;
    resolver_url: string;
    tool_schema_hash?: string;
}

export interface McpMarketplaceVerifyResult {
    verified: boolean;
    trustTier: "verified" | "unverified" | "rejected";
    agentId?: string;
    domain?: string;
    badgeUrl?: string;
    resolverUrl?: string;
    toolSchemaValid?: boolean;
    reasons: string[];
}

/**
 * Build a Creduent `x-creduent` extension block for MCP Marketplace `server.json` / `mcp.json`.
 */
export function buildMcpMarketplaceMetadata(params: {
    agentId: string;
    domain: string;
    toolSchemaHash?: string;
    registryBaseUrl?: string;
}): McpMarketplaceExtension {
    const base = (params.registryBaseUrl ?? "https://creduent.idevsec.com").replace(/\/$/, "");
    const cleanPath = params.agentId.replace(/^(creduent|agent):\/\//, "");
    const out: McpMarketplaceExtension = {
        agent_id: params.agentId,
        domain: params.domain,
        well_known_url: `https://${params.domain}/.well-known/creduent.json`,
        badge_url: `${base}/badge/${cleanPath}.svg`,
        resolver_url: `${base}/resolver?uri=${encodeURIComponent(params.agentId)}`,
    };
    if (params.toolSchemaHash) {
        out.tool_schema_hash = params.toolSchemaHash;
    }
    return out;
}

/**
 * Verify an MCP Marketplace listing (`server.json` / `mcp.json` with `x-creduent`)
 * against a loaded Creduent manifest and optional observed MCP tool definitions.
 */
export async function verifyMcpMarketplaceServer(params: {
    serverMetadata: Record<string, any>;
    manifest: AgentDocument;
    observedTools?: Record<string, unknown>[];
    registryBaseUrl?: string;
}): Promise<McpMarketplaceVerifyResult> {
    const reasons: string[] = [];
    const ext = params.serverMetadata?.["x-creduent"] as Partial<McpMarketplaceExtension> | undefined;
    if (!ext || !ext.agent_id || !ext.domain) {
        return {
            verified: false,
            trustTier: "unverified",
            reasons: ["Missing x-creduent.agent_id or x-creduent.domain metadata."],
        };
    }

    const base = (params.registryBaseUrl ?? "https://creduent.idevsec.com").replace(/\/$/, "");
    const cleanPath = ext.agent_id.replace(/^(creduent|agent):\/\//, "");
    const badgeUrl = ext.badge_url ?? `${base}/badge/${cleanPath}.svg`;
    const resolverUrl = ext.resolver_url ?? `${base}/resolver?uri=${encodeURIComponent(ext.agent_id)}`;

    const verifyRes = await verify(params.manifest, false);
    if (!verifyRes.valid) {
        return {
            verified: false,
            trustTier: "rejected",
            agentId: ext.agent_id,
            domain: ext.domain,
            badgeUrl,
            resolverUrl,
            reasons: [`Manifest signature verification failed: ${verifyRes.reason || "invalid"}`],
        };
    }

    if (verifyRes.agent_id && verifyRes.agent_id !== ext.agent_id) {
        return {
            verified: false,
            trustTier: "rejected",
            agentId: ext.agent_id,
            domain: ext.domain,
            badgeUrl,
            resolverUrl,
            reasons: [`Manifest agent_id '${verifyRes.agent_id}' does not match listing '${ext.agent_id}'.`],
        };
    }

    let toolSchemaValid: boolean | undefined = undefined;
    if (params.observedTools !== undefined) {
        const pinRes = await verifyToolSchemaPin(params.manifest, params.observedTools);
        toolSchemaValid = pinRes.valid;
        if (!pinRes.valid) {
            return {
                verified: false,
                trustTier: "rejected",
                agentId: ext.agent_id,
                domain: ext.domain,
                badgeUrl,
                resolverUrl,
                toolSchemaValid: false,
                reasons: [pinRes.reason || "MCP tool schema pin mismatch (possible rug-pull)."],
            };
        }
        reasons.push("MCP tool schema pin verified");
    }

    reasons.push("Creduent Ed25519 manifest verified");
    return {
        verified: true,
        trustTier: "verified",
        agentId: ext.agent_id,
        domain: ext.domain,
        badgeUrl,
        resolverUrl,
        toolSchemaValid,
        reasons,
    };
}
