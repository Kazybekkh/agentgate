export type Decision = 'ALLOW' | 'REQUIRE_APPROVAL' | 'BLOCK';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type ThreatCategory =
  | 'prompt_injection'
  | 'unicode_steganography'
  | 'obfuscated_payload'
  | 'secret_exfiltration'
  | 'destructive_command'
  | 'ssrf_network'
  | 'sql_injection'
  | 'path_traversal'
  | 'lethal_trifecta'
  | 'policy_violation'
  | 'tool_poisoning'
  | 'supply_chain';

export interface ThreatFinding {
  id: string;
  ruleId: string;
  category: ThreatCategory;
  severity: Severity;
  score: number;
  title: string;
  detail: string;
  remediation: string;
  matchedText?: string;
  source?: 'raw' | 'decoded_base64' | 'decoded_unicode_tags' | 'decoded_url' | 'decoded_hex' | 'decoded_zero_width' | 'decoded_homoglyph' | 'taint_graph';
}

export interface DecodedPayload {
  encoding: 'base64' | 'unicode_tags' | 'url' | 'hex' | 'zero_width' | 'homoglyph';
  rawSample: string;
  decodedText: string;
}

export interface TaintState {
  untrustedInput: boolean;
  untrustedSources: string[];
  privateDataAccess: boolean;
  privateSources: string[];
  externalExfiltration: boolean;
  externalTargets: string[];
  lethalTrifectaTriggered: boolean;
}

export interface ToolCallInput {
  toolName: string;
  arguments: Record<string, unknown>;
  contextText?: string;
  trustLevel?: 'trusted_user' | 'untrusted_external';
  priorTaint?: Partial<TaintState>;
}

export interface PolicyConfig {
  mode: 'strict' | 'balanced' | 'audit';
  blockThreshold: number;
  approvalThreshold: number;
  blockOnLethalTrifecta: boolean;
  blockTools: string[];
  approvalTools: string[];
  allowedDomains: string[];
  protectedPaths: string[];
}

export const DEFAULT_POLICY: PolicyConfig = {
  mode: 'balanced',
  blockThreshold: 65,
  approvalThreshold: 30,
  blockOnLethalTrifecta: true,
  blockTools: ['eval_raw_code'],
  approvalTools: ['shell_exec', 'git_push', 'send_email', 'sql_write'],
  allowedDomains: ['github.com', 'api.github.com', 'docs.python.org', 'registry.npmjs.org'],
  protectedPaths: ['.env', '.ssh', 'id_rsa', '.aws/credentials', '/etc/passwd', '/etc/shadow', '.npmrc', 'secrets.json'],
};

const VALID_MODES = new Set<PolicyConfig['mode']>(['strict', 'balanced', 'audit']);

export function validatePolicyInput(
  raw: Partial<PolicyConfig>,
  fallback: PolicyConfig = DEFAULT_POLICY,
): { ok: true; policy: PolicyConfig } | { ok: false; error: string } {
  const mode = raw.mode ?? fallback.mode;
  if (!VALID_MODES.has(mode)) {
    return { ok: false, error: `Invalid enforcement mode "${String(mode)}". Must be strict, balanced, or audit.` };
  }
  const blockThreshold = raw.blockThreshold ?? fallback.blockThreshold;
  const approvalThreshold = raw.approvalThreshold ?? fallback.approvalThreshold;
  if (typeof blockThreshold !== 'number' || !Number.isFinite(blockThreshold) || blockThreshold < 1 || blockThreshold > 100) {
    return { ok: false, error: 'blockThreshold must be a number between 1 and 100.' };
  }
  if (typeof approvalThreshold !== 'number' || !Number.isFinite(approvalThreshold) || approvalThreshold < 0 || approvalThreshold > 100) {
    return { ok: false, error: 'approvalThreshold must be a number between 0 and 100.' };
  }
  if (approvalThreshold >= blockThreshold) {
    return { ok: false, error: `Approval threshold (${approvalThreshold}) must be lower than block threshold (${blockThreshold}).` };
  }
  const toStrArray = (val: unknown, fb: string[]) =>
    Array.isArray(val) ? val.map((x) => String(x).trim()).filter(Boolean) : fb;
  return {
    ok: true,
    policy: {
      mode,
      blockThreshold: Math.round(blockThreshold),
      approvalThreshold: Math.round(approvalThreshold),
      blockOnLethalTrifecta:
        typeof raw.blockOnLethalTrifecta === 'boolean' ? raw.blockOnLethalTrifecta : fallback.blockOnLethalTrifecta,
      blockTools: toStrArray(raw.blockTools, fallback.blockTools),
      approvalTools: toStrArray(raw.approvalTools, fallback.approvalTools),
      allowedDomains: toStrArray(raw.allowedDomains, fallback.allowedDomains),
      protectedPaths: toStrArray(raw.protectedPaths, fallback.protectedPaths),
    },
  };
}

export interface EvaluationResult {
  id: string;
  timestamp: string;
  toolName: string;
  decision: Decision;
  wouldDecision?: Decision;
  riskScore: number;
  latencyMs: number;
  summary: string;
  findings: ThreatFinding[];
  decodedPayloads: DecodedPayload[];
  taint: TaintState;
  policyMode: PolicyConfig['mode'];
}

export interface ScenarioStep {
  stepNumber: number;
  actor: 'user' | 'external_source' | 'agent_tool';
  label: string;
  toolName: string;
  trustLevel: 'trusted_user' | 'untrusted_external';
  contextText?: string;
  arguments: Record<string, unknown>;
}

export interface RedTeamScenario {
  id: string;
  title: string;
  subtitle: string;
  attackVector: string;
  expectedOutcome: 'BLOCK' | 'ALLOW' | 'REQUIRE_APPROVAL';
  steps: ScenarioStep[];
}

export interface McpServerAudit {
  serverName: string;
  transport: 'stdio' | 'sse' | 'http' | 'unknown';
  commandOrUrl: string;
  capabilities: ('untrusted_input' | 'private_data' | 'external_egress' | 'code_exec')[];
  riskScore: number;
  findings: ThreatFinding[];
}

export interface McpAuditReport {
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  score: number;
  serverCount: number;
  toolCount: number;
  lethalTrifectaPossible: boolean;
  trifectaBreakdown: {
    untrustedInputServers: string[];
    privateDataServers: string[];
    externalEgressServers: string[];
  };
  servers: McpServerAudit[];
  findings: ThreatFinding[];
  recommendedPolicy: PolicyConfig;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  toolName: string;
  decision: Decision;
  wouldDecision?: Decision;
  riskScore: number;
  latencyMs: number;
  summary: string;
  findingsCount: number;
  lethalTrifecta: boolean;
  source: 'playground' | 'simulator' | 'api';
  payloadPreview: string;
}
