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

import { createPrivateKey, sign as cryptoSign } from "node:crypto";
import { canonicalize } from "./crypto.js";
import { agentToDid } from "./did.js";
import { exportVerifiableCredential } from "./vc.js";

export type AgentFactsFormat = "nanda" | "oasf" | "vc_v2";

export interface ExportAgentFactsOptions {
    format?: AgentFactsFormat;
    privateKeyPem?: string;
    didMethod?: "creduent" | "web";
}

export async function exportAgentFacts(
    agent: Record<string, any>,
    opts: ExportAgentFactsOptions = {}
): Promise<Record<string, any>> {
    const fmt = (opts.format || "nanda").toLowerCase();
    const didMethod = opts.didMethod || "creduent";

    if (fmt === "vc_v2" || fmt === "vc") {
        return exportVerifiableCredential({
            record: agent,
            issuerPrivateKeyPem: opts.privateKeyPem,
        });
    }

    const ident = typeof agent?.identity === "object" && agent.identity ? agent.identity : {};
    const policy = typeof agent?.policy === "object" && agent.policy ? agent.policy : {};
    const agentId = String(agent?.agent_id || ident.agent_id || "").trim();
    if (!agentId) {
        throw new Error("agent_id is required to export AgentFacts");
    }

    const did = agentId.includes("://") ? agentToDid(agentId, { method: didMethod }) : agentId;
    const pubKey = agent?.public_key || ident?.keys?.[0]?.public_key || "";
    const endpoint = agent?.endpoint || ident?.endpoint || "";
    const capabilities: string[] = Array.isArray(agent?.capabilities)
        ? agent.capabilities
        : Array.isArray(policy?.capabilities)
        ? policy.capabilities
        : [];
    const protocol = agent?.protocol || ident?.protocol || "https";
    const trustLevel = String(agent?.trust_level || agent?.level || "verified");
    const name = String(agent?.name || ident?.name || agentId.split("/").pop() || agentId);
    const statusList = agent?.status_list ?? null;

    let out: Record<string, any>;
    if (fmt === "nanda") {
        out = {
            schema: "nanda:AgentFacts/v1",
            agent_id: agentId,
            did,
            name,
            trust_level: trustLevel,
            endpoints: endpoint ? [{ protocol, url: endpoint }] : [],
            capabilities,
            verification: {
                public_key: pubKey,
                status_list: statusList,
            },
        };
        if (agent?.expires_at) {
            out.valid_until = agent.expires_at;
        }
    } else if (fmt === "oasf") {
        out = {
            schema_version: "0.7.0",
            agent_id: agentId,
            did,
            name,
            skills: capabilities.map((c) => ({ name: c })),
            locators: endpoint ? [{ type: protocol, url: endpoint }] : [],
            extensions: {
                creduent: {
                    public_key: pubKey,
                    trust_level: trustLevel,
                    protocol,
                    status_list: statusList,
                },
            },
        };
    } else {
        throw new Error(`Unsupported export format '${fmt}'; expected 'nanda', 'oasf', or 'vc_v2'`);
    }

    if (opts.privateKeyPem) {
        const keyObj = createPrivateKey(opts.privateKeyPem);
        const sig = cryptoSign(null, Buffer.from(canonicalize(out), "utf-8"), keyObj);
        out.signature = sig.toString("base64");
    }
    return out;
}
