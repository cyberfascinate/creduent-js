/*
 * Copyright 2026 IDevSec
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { signPopHeader } from "./delegation.js";
import { assertSafeTargetUrl } from "./verify.js";

export interface LeastDisclosureAgent {
    agent_id: string;
    did: string;
    trust_level: string;
    public_key: string;
    visibility: "public" | "fleet" | string;
    matched_capability?: string;
    protocol?: string;
    endpoint?: string;
    status_list?: {
        id: string;
        statusListIndex: string;
        statusListCredential: string;
    };
    registry_id?: string;
}

export interface DiscoverAgentsOptions {
    capability: string;
    registryUrl?: string;
    protocol?: string;
    trustLevel?: string;
    disclosure?: "minimal" | "full";
    limit?: number;
    federated?: boolean;
    agentId?: string;
    privateKeyPem?: string;
    adminKey?: string;
}

export interface CapabilityDiscoveryResult {
    agents: LeastDisclosureAgent[];
    count: number;
    disclosure: "minimal" | "full" | string;
    federated_nodes: Array<Record<string, unknown>>;
}

export async function discoverAgents(
    options: DiscoverAgentsOptions
): Promise<CapabilityDiscoveryResult> {
    const cap = (options?.capability || "").trim();
    if (!cap) {
        throw new Error("capability must be a non-empty string");
    }

    const baseUrl = (options.registryUrl || "https://creduent.idevsec.com").trim();
    assertSafeTargetUrl(baseUrl, false);
    const safeBase = baseUrl.replace(/\/+$/, "");
    const limit = Math.max(1, Math.min(Math.trunc(options.limit ?? 50), 100));
    const disclosure = options.disclosure || "minimal";

    const params = new URLSearchParams({
        capability: cap,
        disclosure,
        limit: String(limit),
    });
    if (options.protocol) params.set("protocol", options.protocol.trim());
    if (options.trustLevel) params.set("trust_level", options.trustLevel.trim());
    if (options.federated) params.set("federated", "true");

    const headers: Record<string, string> = { Accept: "application/json" };
    if (options.adminKey) {
        headers["CREDUENT-ADMIN-KEY"] = options.adminKey;
    } else if (options.agentId && options.privateKeyPem) {
        const { popSignature, timestamp } = signPopHeader({
            delegatePrivateKeyPem: options.privateKeyPem,
            httpMethod: "GET",
            uriPath: "/agents",
            tokenId: options.agentId,
        });
        headers["X-Creduent-Agent"] = options.agentId;
        headers["X-Creduent-PoP"] = popSignature;
        headers["X-Creduent-PoP-Timestamp"] = timestamp;
    }

    const res = await fetch(`${safeBase}/agents?${params.toString()}`, { headers });
    if (!res.ok) {
        throw new Error(`Capability discovery failed with HTTP ${res.status}`);
    }
    const payload = (await res.json()) as any;
    const agents: LeastDisclosureAgent[] = Array.isArray(payload)
        ? payload
        : Array.isArray(payload?.agents)
        ? payload.agents
        : [];
    return {
        agents,
        count: typeof payload?.count === "number" ? payload.count : agents.length,
        disclosure: payload?.disclosure || disclosure,
        federated_nodes: Array.isArray(payload?.federated_nodes)
            ? payload.federated_nodes
            : [],
    };
}
