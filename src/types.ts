export interface AgentRecord {
    agent_id: string;
    issuer: string;
    level: "verified" | "trusted" | "unverified" | "revoked";
    domain: string;
    public_key: string;
    registered_at: string;
    issued_at: string;
    expires_at: string;
}

export interface RegisterPayload {
    agent_id: string;
    domain: string;
    agent_json_url: string;
    metadata?: Record<string, string>;
}

export interface ClientOptions {
    baseUrl?: string;
    headers?: Record<string, string>;
}

export interface KeyRecord {
    public_key: string;
    status: "active" | "revoked";
    expires_at?: string;
    revoked_at?: string;
}

export type AgentProtocol = "mcp" | "a2a" | "openapi" | "grpc" | "ws";

export const VALID_AGENT_PROTOCOLS: readonly AgentProtocol[] = [
    "mcp",
    "a2a",
    "openapi",
    "grpc",
    "ws",
] as const;

export interface AgentDocument {
    version: string;
    agent_id: string;
    owner?: string;
    public_key?: string;
    keys?: KeyRecord[];
    endpoint?: string;
    capabilities?: string[];
    issued_at?: string;
    protocol?: AgentProtocol;
    next_key_hash?: string;
    tool_schema_hash?: string;
    signature?: string;
    [key: string]: any;
}

export interface VerifyResult {
    valid: boolean;
    agent_id?: string;
    dnssec_verified?: boolean;
    protocol?: AgentProtocol;
    next_key_hash?: string;
    tool_schema_hash?: string;
    reason?: string;
    document?: AgentDocument;
}

export interface KeyRotationVerifyResult {
    valid: boolean;
    next_key_hash?: string;
    matched_public_key?: string;
    reason?: string;
}

export interface ToolSchemaPinResult {
    valid: boolean;
    expected_hash?: string;
    observed_hash?: string;
    reason?: string;
}

export interface RenewPayload {
    agent_id: string;
    new_expires_at: string;
    signature: string;
}

export interface RenewResult extends AgentRecord {}

export interface WebhookPayload {
    agent_id: string;
    webhook_url: string;
    signature: string;
}

export interface WebhookResult {
    agent_id: string;
    webhook_url: string;
}

export interface DiscoveryResult {
    target_agent_id: string;
    endpoint?: string;
    capabilities?: string[];
    authenticated: boolean;
    error?: string;
}
