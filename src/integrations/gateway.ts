import { verifyDelegationChain } from "../delegation.js";
import { verifyHttpRequest } from "../http_signatures.js";
import { AgentPolicyObject, evaluatePolicy, PolicyDecision } from "../policy.js";

export interface GatewayVerifyOptions {
    method: string;
    url: string;
    headers: Record<string, string>;
    body?: string | Uint8Array;
    action: string;
    policy: AgentPolicyObject;
    trustedPublicKeys?: Record<string, string>;
    trustLevels?: Record<string, string>;
    seenNonces?: Set<string>;
    reversibility?: string;
    /** Optional dynamic API key broker scoped by verified effective capabilities. */
    apiKeyBroker?: (agentId: string, scopedCapabilities: string[]) => string | undefined | Promise<string | undefined>;
}

export interface GatewayVerifyResult {
    allowed: boolean;
    statusCode: number;
    decision: PolicyDecision;
    agentId?: string;
    httpSignatureValid: boolean;
    delegationValid: boolean;
    scopedCapabilities: string[];
    scopedApiKey?: string;
    error?: string;
    errorCode?: string;
}

function parseCdtHeader(raw: string): Record<string, unknown>[] {
    const trimmed = raw.trim();
    let jsonStr = trimmed;
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
        jsonStr = Buffer.from(trimmed, "base64").toString("utf8");
    }
    const parsed = JSON.parse(jsonStr);
    return Array.isArray(parsed) ? parsed : [parsed];
}

/**
 * Zero-Trust Gateway PEP combining CREDUENT-015 (RFC 9421), CREDUENT-007 (CDT + PoP),
 * CREDUENT-014 (APO), and dynamic API key scoping for LLM/MCP gateways and edge WAFs.
 */
export async function verifyGatewayRequest(options: GatewayVerifyOptions): Promise<GatewayVerifyResult> {
    const {
        method,
        url,
        headers,
        body,
        action,
        policy,
        trustedPublicKeys = {},
        trustLevels = {},
        seenNonces,
        reversibility = "read-only",
        apiKeyBroker,
    } = options;

    const lowerHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers || {})) {
        lowerHeaders[k.toLowerCase()] = v;
    }

    let httpSigValid = false;
    let agentId: string | undefined = lowerHeaders["x-creduent-agent"];

    if (lowerHeaders["signature-input"] || lowerHeaders["signature"] || policy.requireHttpSignature) {
        const sigRes = verifyHttpRequest({
            method,
            url,
            headers: lowerHeaders,
            body,
            trustedPublicKeys,
            seenNonces,
        });
        if (!sigRes.valid) {
            return {
                allowed: false,
                statusCode: 401,
                decision: {
                    decision: "deny",
                    reason: sigRes.error || "HTTP signature verification failed.",
                    reasonCode: sigRes.errorCode || "HTTP_SIG_INVALID",
                },
                agentId: sigRes.keyid ?? agentId,
                httpSignatureValid: false,
                delegationValid: false,
                scopedCapabilities: [],
                error: sigRes.error,
                errorCode: sigRes.errorCode,
            };
        }
        httpSigValid = true;
        agentId = sigRes.keyid ?? agentId;
    }

    let delegationValid = false;
    let scopedCapabilities: string[] = [];
    const cdtHeader = lowerHeaders["x-creduent-cdt"];

    if (cdtHeader || policy.requireDelegation) {
        if (!cdtHeader) {
            return {
                allowed: false,
                statusCode: 401,
                decision: {
                    decision: "deny",
                    reason: "Missing X-Creduent-CDT header.",
                    reasonCode: "POLICY_DELEGATION_REQUIRED",
                },
                agentId,
                httpSignatureValid: httpSigValid,
                delegationValid: false,
                scopedCapabilities: [],
                error: "Missing X-Creduent-CDT header.",
                errorCode: "POLICY_DELEGATION_REQUIRED",
            };
        }

        let cdtChain: Record<string, unknown>[];
        try {
            cdtChain = parseCdtHeader(cdtHeader);
        } catch {
            return {
                allowed: false,
                statusCode: 400,
                decision: {
                    decision: "deny",
                    reason: "Malformed X-Creduent-CDT header.",
                    reasonCode: "CDT_MALFORMED",
                },
                agentId,
                httpSignatureValid: httpSigValid,
                delegationValid: false,
                scopedCapabilities: [],
                error: "Malformed X-Creduent-CDT header.",
                errorCode: "CDT_MALFORMED",
            };
        }

        const parsedUrl = new URL(url);
        const delRes = await verifyDelegationChain({
            cdtChain,
            targetAction: action,
            popSignature: lowerHeaders["x-creduent-pop"],
            popTimestamp: lowerHeaders["x-creduent-pop-timestamp"] ?? lowerHeaders["x-creduent-timestamp"],
            httpMethod: method,
            uriPath: parsedUrl.pathname || "/",
            trustedPublicKeys,
        });
        if (!delRes.valid) {
            return {
                allowed: false,
                statusCode: 403,
                decision: {
                    decision: "deny",
                    reason: delRes.error || "Delegation verification failed.",
                    reasonCode: delRes.errorCode || "CDT_INVALID",
                },
                agentId: agentId ?? delRes.leafDelegate,
                httpSignatureValid: httpSigValid,
                delegationValid: false,
                scopedCapabilities: [],
                error: delRes.error,
                errorCode: delRes.errorCode,
            };
        }
        delegationValid = true;
        agentId = agentId ?? delRes.leafDelegate;
        scopedCapabilities = delRes.allowedCapabilities ?? [];
    }

    const resolvedAgentId = agentId ?? "";
    let trustLevel = "unverified";
    if (httpSigValid || delegationValid) {
        trustLevel = trustLevels[resolvedAgentId] ?? (httpSigValid ? "verified" : "unverified");
    }

    const decision = evaluatePolicy(policy, {
        agentId: resolvedAgentId,
        action,
        method,
        trustLevel,
        httpSignatureValid: httpSigValid,
        delegationValid,
        effectiveCapabilities: scopedCapabilities,
        reversibility,
    });

    if (decision.decision !== "allow") {
        return {
            allowed: false,
            statusCode: 403,
            decision,
            agentId: resolvedAgentId || undefined,
            httpSignatureValid: httpSigValid,
            delegationValid,
            scopedCapabilities,
            error: decision.reason,
            errorCode: decision.reasonCode,
        };
    }

    const scopedApiKey = apiKeyBroker ? await apiKeyBroker(resolvedAgentId, scopedCapabilities) : undefined;
    return {
        allowed: true,
        statusCode: 200,
        decision,
        agentId: resolvedAgentId || undefined,
        httpSignatureValid: httpSigValid,
        delegationValid,
        scopedCapabilities,
        scopedApiKey,
    };
}

export interface CloudflareWorkerGatewayConfig {
    policy: AgentPolicyObject;
    trustedPublicKeys?: Record<string, string>;
    trustLevels?: Record<string, string>;
    seenNonces?: Set<string>;
    actionExtractor?: (request: Request) => string;
    apiKeyBroker?: (agentId: string, scopedCapabilities: string[]) => string | undefined | Promise<string | undefined>;
}

/**
 * Create a Cloudflare Workers / Web Fetch API edge WAF handler enforcing Creduent
 * RFC 9421 signatures, CDT/PoP delegation, APO policy, and dynamic API key scoping.
 */
export function createCloudflareWorkerHandler(
    config: CloudflareWorkerGatewayConfig,
    upstreamFetch: (request: Request) => Promise<Response> = (req) => fetch(req)
) {
    return async (request: Request): Promise<Response> => {
        const headers: Record<string, string> = {};
        request.headers.forEach((value, key) => {
            headers[key] = value;
        });

        const bodyText =
            request.method !== "GET" && request.method !== "HEAD" ? await request.text() : undefined;
        const parsedUrl = new URL(request.url);
        const action = config.actionExtractor
            ? config.actionExtractor(request)
            : headers["x-creduent-action"] || parsedUrl.pathname;

        const result = await verifyGatewayRequest({
            method: request.method,
            url: request.url,
            headers,
            body: bodyText,
            action,
            policy: config.policy,
            trustedPublicKeys: config.trustedPublicKeys,
            trustLevels: config.trustLevels,
            seenNonces: config.seenNonces,
            apiKeyBroker: config.apiKeyBroker,
        });

        if (!result.allowed) {
            return new Response(
                JSON.stringify({
                    error: result.errorCode ?? "GATEWAY_DENIED",
                    message: result.error ?? result.decision.reason,
                    decision: result.decision.decision,
                }),
                {
                    status: result.statusCode,
                    headers: { "content-type": "application/json" },
                }
            );
        }

        const forwardedHeaders = new Headers(request.headers);
        if (result.agentId) {
            forwardedHeaders.set("x-creduent-verified-agent", result.agentId);
        }
        forwardedHeaders.set("x-creduent-scoped-capabilities", result.scopedCapabilities.join(","));
        if (result.scopedApiKey) {
            forwardedHeaders.set("authorization", `Bearer ${result.scopedApiKey}`);
        }

        const forwardedRequest = new Request(request.url, {
            method: request.method,
            headers: forwardedHeaders,
            body: bodyText,
        });
        return upstreamFetch(forwardedRequest);
    };
}
