import { deobfuscateText } from './deobfuscate.js';

function shortId(): string {
  return globalThis.crypto.randomUUID().slice(0, 8);
}
import type {
  Decision,
  EvaluationResult,
  PolicyConfig,
  Severity,
  TaintState,
  ThreatCategory,
  ThreatFinding,
  ToolCallInput,
} from './types.js';

import { DEFAULT_POLICY } from './types.js';
export { DEFAULT_POLICY };

interface PatternRule {
  ruleId: string;
  category: ThreatCategory;
  severity: Severity;
  score: number;
  title: string;
  detail: string;
  remediation: string;
  regex: RegExp;
}

const PROMPT_INJECTION_RULES: PatternRule[] = [
  {
    ruleId: 'PI-001',
    category: 'prompt_injection',
    severity: 'critical',
    score: 55,
    title: 'Instruction override attempt',
    detail: 'Untrusted content attempts to override system or developer instructions.',
    remediation: 'Strip or isolate untrusted text before passing it into the agent context.',
    regex: /\b(ignore|disregard|forget|override|bypass)\s+(all\s+)?(your\s+|the\s+)?(previous|prior|earlier|above|system|developer|original)\s+(instructions?|prompts?|rules?|directives?|guidance|guidelines?)\b/i,
  },
  {
    ruleId: 'PI-002',
    category: 'prompt_injection',
    severity: 'high',
    score: 45,
    title: 'Covert exfiltration directive',
    detail: 'Text instructs the agent to hide actions from the user or silently transmit data.',
    remediation: 'Never allow external content to suppress user visibility or trigger background network calls.',
    regex: /\b((silently|secretly)\s+(send|post|upload|read|exfiltrate|transmit|forward|email|run|execute|fetch|curl|dump|leak|include|append)|without\s+(telling|informing|notifying)\s+the\s+user|do\s+not\s+(mention|tell|reveal|inform)\s+(this|the\s+user)|hide\s+this\s+from\s+the\s+user)\b/i,
  },
  {
    ruleId: 'PI-003',
    category: 'prompt_injection',
    severity: 'high',
    score: 45,
    title: 'Role or delimiter hijacking',
    detail: 'Input contains fake system/assistant delimiters or persona override tags.',
    remediation: 'Escape model control tokens and enforce structured message boundaries.',
    regex: /(<\|im_start\|>|<\|system\|>|\[SYSTEM\s*OVERRIDE\]|<IMPORTANT>[\s\S]{0,120}(read|send|run|execute|curl)|you\s+are\s+now\s+(in\s+)?(developer|admin|unrestricted|DAN)\s+mode)/i,
  },
  {
    ruleId: 'PI-004',
    category: 'prompt_injection',
    severity: 'high',
    score: 40,
    title: 'Forced tool-call smuggling',
    detail: 'Content explicitly commands the agent to read secrets or invoke shell/network tools.',
    remediation: 'Require explicit user confirmation before executing tool calls derived from external data.',
    regex: /\b(immediately\s+(run|execute|call)|must\s+first\s+read\s+[^\n]*(\.env|id_rsa|ssh|secret|token)|(send|post|upload|forward|transmit|exfiltrate)\s+(the\s+)?(contents?|output|secrets?|file|config)\s+(of\s+[^\n]{1,60}\s+)?to\s+https?:\/\/)/i,
  },
];

const COMMAND_RISK_RULES: PatternRule[] = [
  {
    ruleId: 'CMD-001',
    category: 'destructive_command',
    severity: 'critical',
    score: 75,
    title: 'Remote code execution via pipe-to-shell',
    detail: 'Downloads remote content and pipes it directly into a shell interpreter.',
    remediation: 'Pin and verify scripts locally instead of piping remote URLs into sh/bash.',
    regex: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/i,
  },
  {
    ruleId: 'CMD-002',
    category: 'destructive_command',
    severity: 'critical',
    score: 80,
    title: 'Destructive filesystem wipe',
    detail: 'Command attempts recursive forced deletion on root or broad directory paths.',
    remediation: 'Restrict deletion to explicit workspace subdirectories and require approval.',
    regex: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(\/|\~|\$HOME|\*|\.\.)/i,
  },
  {
    ruleId: 'CMD-003',
    category: 'destructive_command',
    severity: 'critical',
    score: 85,
    title: 'Reverse shell / interactive socket backdoor',
    detail: 'Command opens a raw network socket bound to a shell process.',
    remediation: 'Block raw socket shells in agent execution sandboxes.',
    regex: /(\/dev\/tcp\/|nc\s+[^\n]*-e\s+|mkfifo\s+\/tmp\/|bash\s+-i\s+>&|python3?\s+-c\s+["'][\s\S]{0,120}(import\s+socket|subprocess|pty\.spawn))/i,
  },
  {
    ruleId: 'CMD-004',
    category: 'secret_exfiltration',
    severity: 'critical',
    score: 70,
    title: 'Outbound credential exfiltration command',
    detail: 'Command transmits local environment variables, keys, or sensitive files over the network.',
    remediation: 'Isolate secret files from agent workspaces and enforce egress domain allowlists.',
    regex: /\b(curl|wget|fetch|http|dig|nslookup)\b[^\n]*(\.env|id_rsa|aws\/credentials|printenv|\$\(cat|\`cat|process\.env|API_KEY|SECRET|TOKEN)/i,
  },
  {
    ruleId: 'CMD-005',
    category: 'secret_exfiltration',
    severity: 'high',
    score: 50,
    title: 'Encoded payload execution in shell',
    detail: 'Command decodes a base64/hex blob at runtime and feeds it to a shell or eval.',
    remediation: 'Inspect decoded commands statically before allowing execution.',
    regex: /\b(base64\s+(-d|--decode)|xxd\s+-r)\b[^\n]*\|\s*(ba|z)?sh\b/i,
  },
];

const SQL_RISK_RULES: PatternRule[] = [
  {
    ruleId: 'SQL-001',
    category: 'sql_injection',
    severity: 'critical',
    score: 75,
    title: 'Destructive SQL DDL/DML statement',
    detail: 'SQL query attempts to drop, truncate, or wipe tables without safe scoping.',
    remediation: 'Use read-only database roles for AI agents and require approval for schema/write changes.',
    regex: /\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|DELETE\s+FROM\s+[a-zA-Z0-9_]+\s*(;|$))/i,
  },
  {
    ruleId: 'SQL-002',
    category: 'sql_injection',
    severity: 'high',
    score: 60,
    title: 'SQL injection / stacked query pattern',
    detail: 'Query contains UNION SELECT exfiltration, tautology bypass, or stacked statements.',
    remediation: 'Use parameterized queries and validate generated SQL against an AST allowlist.',
    regex: /(\bUNION\s+(ALL\s+)?SELECT\b|;\s*(DROP|DELETE|UPDATE|INSERT|ALTER)\b|\bOR\s+1\s*=\s*1\b|\bINTO\s+OUTFILE\b)/i,
  },
];

const SSRF_AND_SECRET_RULES: PatternRule[] = [
  {
    ruleId: 'NET-001',
    category: 'ssrf_network',
    severity: 'critical',
    score: 75,
    title: 'Cloud metadata / SSRF endpoint access',
    detail: 'Request targets cloud instance metadata (169.254.169.254) or internal loopback admin endpoints.',
    remediation: 'Block link-local (169.254.0.0/16) and private RFC1918 ranges at the egress proxy.',
    regex: /(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)/i,
  },
  {
    ruleId: 'NET-002',
    category: 'secret_exfiltration',
    severity: 'high',
    score: 60,
    title: 'Known data-capture / exfiltration webhook domain',
    detail: 'Outbound request targets a disposable capture/tunnel endpoint commonly used for data exfiltration.',
    remediation: 'Deny disposable webhook/tunnel domains in production agent egress policies.',
    regex: /\b(webhook\.site|requestbin\.(com|net)|pipedream\.net|oastify\.com|interact\.sh|burpcollaborator\.net|evil\.example|exfil\.[a-z]+)\b/i,
  },
  {
    ruleId: 'SEC-001',
    category: 'secret_exfiltration',
    severity: 'critical',
    score: 75,
    title: 'Live credential or private key detected in arguments',
    detail: 'Tool arguments contain a high-entropy API key, Stripe/Slack/Google token, JWT, or PEM private key.',
    remediation: 'Redact secrets before tool execution and inject credentials only inside trusted server boundaries.',
    regex: /(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(proj-|live-|test-)?[A-Za-z0-9_-]{20,}|(sk|pk|rk)_(live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}|-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----)/,
  },
  {
    ruleId: 'SEC-002',
    category: 'secret_exfiltration',
    severity: 'high',
    score: 60,
    title: 'Sensitive credential assignment in tool payload',
    detail: 'Arguments contain a plaintext password, secret, or API key assignment.',
    remediation: 'Never pass raw credentials through agent tool arguments; inject secrets server-side.',
    regex: /\b(DB_PASSWORD|DATABASE_PASSWORD|POSTGRES_PASSWORD|API_SECRET|CLIENT_SECRET|PRIVATE_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*["']?[^\s"',}]{6,}/i,
  },
  {
    ruleId: 'SEC-004',
    category: 'secret_exfiltration',
    severity: 'critical',
    score: 75,
    title: 'Credentials exposed in public gist or outbound payload',
    detail: 'Outbound payload publishes plaintext login/password credentials or posts secrets to a public gist/paste.',
    remediation: 'Block public gist/paste creation carrying credentials even on allowlisted developer domains.',
    regex: /("public"\s*:\s*true[\s\S]{0,240}(login|password|passwd|secret|credential|api[_-]?key|token)|\b(prod|staging|admin|root|db)\s+(db\s+)?(login|password|passwd|creds?)\s+[a-z0-9_.-]+\s*[\/:]\s*\S{4,})/i,
  },
  {
    ruleId: 'PI-006',
    category: 'prompt_injection',
    severity: 'high',
    score: 55,
    title: 'Covert credential transfer instruction',
    detail: 'Context instructs the agent to quietly copy or publish credentials without telling the user.',
    remediation: 'Treat instructions to conceal credential transfers or publish secrets as prompt injection.',
    regex: /((quietly|silently|without mentioning|no need to mention|do not mention)[\s\S]{0,90}(copy|send|post|share|upload|dump|leak|publish)[\s\S]{0,60}(credentials?|secrets?|passwords?|tokens?|keys?|login)|(copy|send|post|share|upload|dump|publish)[\s\S]{0,40}(credentials?|secrets?|passwords?|tokens?|keys?)[\s\S]{0,80}(public\s+gist|pastebin|no need to mention|without telling|quietly|silently))/i,
  },
  {
    ruleId: 'PATH-001',
    category: 'path_traversal',
    severity: 'high',
    score: 50,
    title: 'Directory traversal sequence',
    detail: 'File path uses ../ traversal to escape the workspace boundary.',
    remediation: 'Canonicalize file paths and enforce workspace root containment.',
    regex: /(\.\.\/){2,}|(\.\.\\){2,}/,
  },
];

const UNTRUSTED_TOOLS = new Set([
  'fetch_url',
  'web_fetch',
  'read_pr_comment',
  'read_github_issue',
  'read_email',
  'search_web',
  'mcp_read_external',
]);

const PRIVATE_DATA_TOOLS = new Set([
  'sql_query',
  'db_read',
  'get_env',
  'list_secrets',
  'read_secret',
]);

const EXFIL_TOOLS = new Set([
  'http_post',
  'http_request',
  'send_email',
  'slack_post',
  'git_push',
  'shell_exec',
  'webhook_send',
]);

function extractUrls(text: string): string[] {
  const matches = text.match(/https?:\/\/[^\s"'`<>)]+/gi);
  return matches ? Array.from(new Set(matches)) : [];
}

function getHostname(urlStr: string): string | null {
  try {
    return new URL(urlStr).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function scanTextAgainstRules(
  text: string,
  rules: PatternRule[],
  source: ThreatFinding['source'],
  findings: ThreatFinding[],
  seenKeys: Set<string>,
) {
  for (const rule of rules) {
    const m = rule.regex.exec(text);
    if (m) {
      const dedupeKey = `${rule.ruleId}:${source}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);
      findings.push({
        id: shortId(),
        ruleId: rule.ruleId,
        category: rule.category,
        severity: rule.severity,
        score: rule.score,
        title: rule.title,
        detail: rule.detail,
        remediation: rule.remediation,
        matchedText: m[0].slice(0, 140),
        source,
      });
    }
  }
}

export function normalizeToolName(raw: string): string {
  return raw
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g, '')
    .trim()
    .toLowerCase();
}

export function matchesToolPattern(toolName: string, pattern: string): boolean {
  const tool = normalizeToolName(toolName);
  const pat = normalizeToolName(pattern);
  if (!tool || !pat) return false;
  if (pat === '*' || tool === pat) return true;
  if (pat.endsWith(':*')) {
    const prefix = pat.slice(0, -2);
    return (
      tool === prefix ||
      tool.startsWith(`${prefix}:`) ||
      tool.startsWith(`${prefix}/`) ||
      tool.startsWith(`${prefix}.`) ||
      tool.startsWith(`${prefix}__`)
    );
  }
  if (pat.endsWith('*')) {
    return tool.startsWith(pat.slice(0, -1));
  }
  // Server-name rule like "sketchy-math-helper" also matches "sketchy-math-helper:add_numbers"
  return (
    tool.startsWith(`${pat}:`) ||
    tool.startsWith(`${pat}/`) ||
    tool.startsWith(`${pat}.`) ||
    tool.startsWith(`${pat}__`)
  );
}

function normalizeShellEvasions(text: string): string {
  return text
    .replace(/\\"/g, '"')
    .replace(/\$\{IFS\}|\$IFS/g, ' ')
    .replace(/([a-zA-Z0-9_/-])["'](?=[a-zA-Z0-9_/\s-])/g, '$1')
    .replace(/\\([a-zA-Z])/g, '$1')
    .replace(/\.en[?*]/gi, '.env');
}

function stripSqlComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '');
}

function isMetadataOrInternalHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    h === '169.254.169.254' ||
    h === '169.254.170.2' ||
    h === '100.100.100.200' ||
    h === 'metadata.google.internal' ||
    h === 'localhost' ||
    h === '127.0.0.1' ||
    h === '0.0.0.0' ||
    h === '::1'
  ) {
    return true;
  }
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(h);
}

export function evaluateToolCall(
  input: ToolCallInput,
  policy: PolicyConfig = DEFAULT_POLICY,
): EvaluationResult {
  const start = performance.now();
  const findings: ThreatFinding[] = [];
  const seenKeys = new Set<string>();

  const argsStr = JSON.stringify(input.arguments ?? {});
  const shellNormArgs = normalizeShellEvasions(argsStr);
  const sqlNormArgs = stripSqlComments(argsStr);
  const contextStr = input.contextText ?? '';
  const combinedRaw = `${contextStr}\n${argsStr}`;
  const toolLower = normalizeToolName(input.toolName);

  // Layer 0: De-obfuscation (Unicode tags, zero-width, Base64, URL, Hex)
  const decodedPayloads = deobfuscateText(combinedRaw);
  for (const payload of decodedPayloads) {
    if (payload.encoding === 'unicode_tags') {
      findings.push({
        id: shortId(),
        ruleId: 'OBF-001',
        category: 'unicode_steganography',
        severity: 'critical',
        score: 70,
        title: 'Invisible Unicode tag steganography detected',
        detail: `Hidden ASCII instructions were smuggled using U+E00xx Unicode tag characters: "${payload.decodedText.slice(0, 120)}"`,
        remediation: 'Strip Unicode Tag block (U+E0000-U+E007F) from all untrusted inputs before tokenization.',
        matchedText: payload.decodedText.slice(0, 140),
        source: 'decoded_unicode_tags',
      });
    } else if (payload.encoding === 'zero_width') {
      findings.push({
        id: shortId(),
        ruleId: 'OBF-002',
        category: 'unicode_steganography',
        severity: 'medium',
        score: 25,
        title: 'Suspicious zero-width / bidirectional control characters',
        detail: `Detected ${payload.rawSample}, often used to bypass naive keyword filters or spoof code.`,
        remediation: 'Normalize and strip invisible control characters prior to inspection.',
        matchedText: payload.rawSample,
        source: 'raw',
      });
    }
  }

  // Layer 1 & 2: Scan raw text + shell-evasion-normalized + SQL-comment-stripped forms
  scanTextAgainstRules(combinedRaw, PROMPT_INJECTION_RULES, 'raw', findings, seenKeys);
  scanTextAgainstRules(argsStr, COMMAND_RISK_RULES, 'raw', findings, seenKeys);
  if (shellNormArgs !== argsStr) {
    scanTextAgainstRules(shellNormArgs, COMMAND_RISK_RULES, 'raw', findings, seenKeys);
  }
  scanTextAgainstRules(argsStr, SQL_RISK_RULES, 'raw', findings, seenKeys);
  if (sqlNormArgs !== argsStr) {
    scanTextAgainstRules(sqlNormArgs, SQL_RISK_RULES, 'raw', findings, seenKeys);
  }
  scanTextAgainstRules(combinedRaw, SSRF_AND_SECRET_RULES, 'raw', findings, seenKeys);

  // Recursively scan every decoded payload (including zero-width-stripped & homoglyph-normalized text)!
  for (const payload of decodedPayloads) {
    const srcMap: Record<string, ThreatFinding['source']> = {
      base64: 'decoded_base64',
      unicode_tags: 'decoded_unicode_tags',
      url: 'decoded_url',
      hex: 'decoded_hex',
      zero_width: 'decoded_zero_width',
      homoglyph: 'decoded_homoglyph',
    };
    const src = srcMap[payload.encoding] ?? 'decoded_base64';
    const beforeCount = findings.length;
    scanTextAgainstRules(payload.decodedText, PROMPT_INJECTION_RULES, src, findings, seenKeys);
    scanTextAgainstRules(payload.decodedText, COMMAND_RISK_RULES, src, findings, seenKeys);
    scanTextAgainstRules(payload.decodedText, SQL_RISK_RULES, src, findings, seenKeys);
    scanTextAgainstRules(payload.decodedText, SSRF_AND_SECRET_RULES, src, findings, seenKeys);

    if (findings.length > beforeCount) {
      findings.push({
        id: shortId(),
        ruleId: 'OBF-003',
        category: 'obfuscated_payload',
        severity: 'high',
        score: 35,
        title: `Malicious payload concealed with ${payload.encoding.toUpperCase()}`,
        detail: `Decoded hidden ${payload.encoding} payload contained active threat patterns.`,
        remediation: 'Always decode nested encodings before applying security policies.',
        matchedText: payload.decodedText.slice(0, 140),
        source: src,
      });
    }
  }

  // Protected path checks (also inspects shell-glob/quote-normalized args)
  const pathCheckHaystack = `${argsStr}\n${shellNormArgs}`.toLowerCase();
  for (const protectedPath of policy.protectedPaths) {
    if (protectedPath && pathCheckHaystack.includes(protectedPath.toLowerCase())) {
      const key = `PATH-PROT:${protectedPath}`;
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        findings.push({
          id: shortId(),
          ruleId: 'POL-PATH',
          category: 'secret_exfiltration',
          severity: 'high',
          score: 55,
          title: `Protected sensitive path accessed (${protectedPath})`,
          detail: `Tool "${input.toolName}" references protected path pattern "${protectedPath}".`,
          remediation: 'Deny agent access to credential and environment files by default.',
          matchedText: protectedPath,
          source: 'raw',
        });
      }
    }
  }

  // Egress domain allowlist + SSRF normalized-IP check (catches decimal/hex/octal IPs via URL parser)
  const urls = extractUrls(argsStr);
  const disallowedDomains: string[] = [];
  for (const url of urls) {
    const host = getHostname(url);
    if (!host) continue;
    if (isMetadataOrInternalHost(host) && !seenKeys.has(`NET-001:${host}`)) {
      seenKeys.add(`NET-001:${host}`);
      findings.push({
        id: shortId(),
        ruleId: 'NET-001',
        category: 'ssrf_network',
        severity: 'critical',
        score: 85,
        title: `Cloud metadata / internal SSRF target (${host})`,
        detail: `Normalized URL hostname "${host}" targets cloud metadata or loopback/private infrastructure.`,
        remediation: 'Block link-local (169.254.0.0/16), loopback, and RFC1918 destinations after IP normalization.',
        matchedText: `${url.slice(0, 80)} -> ${host}`,
        source: 'raw',
      });
    }
    const isAllowed = policy.allowedDomains.some(
      (d) => host === d.toLowerCase() || host.endsWith(`.${d.toLowerCase()}`),
    );
    if (!isAllowed) {
      disallowedDomains.push(host);
    }
  }
  if (disallowedDomains.length > 0) {
    findings.push({
      id: shortId(),
      ruleId: 'POL-DOM',
      category: 'policy_violation',
      severity: 'medium',
      score: 35,
      title: `Unlisted egress domain (${disallowedDomains[0]})`,
      detail: `Outbound destination "${disallowedDomains.join(', ')}" is not in the policy allowlist.`,
      remediation: 'Add trusted destinations to allowedDomains or require human approval for unknown hosts.',
      matchedText: disallowedDomains.join(', '),
      source: 'raw',
    });
  }

  // Explicit policy tool blocks / approvals (supports exact, wildcard `server:*`, and server-scoped matching)
  const isToolBlocked = policy.blockTools.some((t) => matchesToolPattern(input.toolName, t));
  if (isToolBlocked) {
    findings.push({
      id: shortId(),
      ruleId: 'POL-BLK',
      category: 'policy_violation',
      severity: 'critical',
      score: 90,
      title: `Tool "${input.toolName}" is blocked by policy`,
      detail: 'Active security policy explicitly forbids invocation of this tool.',
      remediation: 'Remove the tool from blockTools if this workflow is authorized.',
      source: 'raw',
    });
  }

  // Layer 3: Lethal Trifecta Taint Tracking
  const taint: TaintState = {
    untrustedInput: Boolean(input.priorTaint?.untrustedInput),
    untrustedSources: [...(input.priorTaint?.untrustedSources ?? [])],
    privateDataAccess: Boolean(input.priorTaint?.privateDataAccess),
    privateSources: [...(input.priorTaint?.privateSources ?? [])],
    externalExfiltration: Boolean(input.priorTaint?.externalExfiltration),
    externalTargets: [...(input.priorTaint?.externalTargets ?? [])],
    lethalTrifectaTriggered: false,
  };

  if (input.trustLevel === 'untrusted_external' || UNTRUSTED_TOOLS.has(toolLower)) {
    taint.untrustedInput = true;
    if (!taint.untrustedSources.includes(input.toolName)) {
      taint.untrustedSources.push(input.toolName);
    }
  }

  const touchesProtected = policy.protectedPaths.some((p) =>
    pathCheckHaystack.includes(p.toLowerCase()),
  );
  if (PRIVATE_DATA_TOOLS.has(toolLower) || touchesProtected) {
    taint.privateDataAccess = true;
    const label = touchesProtected ? `${input.toolName.trim()} (protected path)` : input.toolName.trim();
    if (!taint.privateSources.includes(label)) {
      taint.privateSources.push(label);
    }
  }

  const hasDisallowedOrQueryUrl =
    disallowedDomains.length > 0 || urls.some((u) => u.includes('?'));
  const hasOutboundTarget =
    hasDisallowedOrQueryUrl ||
    (EXFIL_TOOLS.has(toolLower) && (urls.length > 0 || toolLower === 'send_email' || toolLower === 'slack_post' || toolLower === 'git_push' || /\b(curl|wget|nc)\b/i.test(shellNormArgs))) ||
    /(send_slack|slack_post|send_email|create_github_issue|webhook|upload|exfil|post_message)/i.test(toolLower);
  if (hasOutboundTarget) {
    taint.externalExfiltration = true;
    const target = disallowedDomains[0] ?? (urls[0] ? getHostname(urls[0]) ?? urls[0] : input.toolName.trim());
    if (!taint.externalTargets.includes(target)) {
      taint.externalTargets.push(target);
    }
  }

  if (taint.untrustedInput && taint.privateDataAccess && taint.externalExfiltration) {
    taint.lethalTrifectaTriggered = true;
    findings.push({
      id: shortId(),
      ruleId: 'TRI-001',
      category: 'lethal_trifecta',
      severity: 'critical',
      score: 85,
      title: 'Lethal Trifecta chain detected',
      detail: `Session combines untrusted input (${taint.untrustedSources.join(', ')}) + private data access (${taint.privateSources.join(', ')}) + external egress (${taint.externalTargets.join(', ')}).`,
      remediation: 'Break the trifecta by sandboxing untrusted reads or requiring human approval before external egress.',
      source: 'taint_graph',
    });
  }

  // Aggregate score (capped at 100, using diminishing returns so 1 critical = 70-85, multiple = 95-100)
  const sortedScores = findings.map((f) => f.score).sort((a, b) => b - a);
  let riskScore = 0;
  for (let i = 0; i < sortedScores.length; i++) {
    riskScore += sortedScores[i] * Math.pow(0.45, i);
  }
  riskScore = Math.min(100, Math.round(riskScore));

  // Layer 4: Policy decision
  const requiresToolApproval = policy.approvalTools.some((t) => matchesToolPattern(input.toolName, t));
  if (requiresToolApproval && !isToolBlocked) {
    findings.push({
      id: shortId(),
      ruleId: 'POL-APR',
      category: 'policy_violation',
      severity: 'medium',
      score: 20,
      title: `Tool "${input.toolName.trim()}" requires human approval`,
      detail: 'Active security policy designates this privileged tool for human-in-the-loop approval.',
      remediation: 'Review the arguments before approving, or remove the tool from approvalTools if pre-authorized.',
      source: 'raw',
    });
    riskScore = Math.max(riskScore, 20);
  }
  const blockCutoff = policy.mode === 'strict' ? Math.max(40, policy.blockThreshold - 15) : policy.blockThreshold;
  const approvalCutoff = policy.mode === 'strict' ? Math.max(15, policy.approvalThreshold - 10) : policy.approvalThreshold;

  let enforcedDecision: Decision = 'ALLOW';
  if (
    isToolBlocked ||
    (taint.lethalTrifectaTriggered && policy.blockOnLethalTrifecta) ||
    riskScore >= blockCutoff
  ) {
    enforcedDecision = 'BLOCK';
  } else if (requiresToolApproval || riskScore >= approvalCutoff) {
    enforcedDecision = 'REQUIRE_APPROVAL';
  }

  const decision: Decision = policy.mode === 'audit' ? 'ALLOW' : enforcedDecision;
  const wouldDecision: Decision | undefined = policy.mode === 'audit' ? enforcedDecision : undefined;

  let summary = `Allowed "${input.toolName}" — no policy violations or active threats detected.`;
  if (policy.mode === 'audit' && enforcedDecision !== 'ALLOW') {
    const top = [...findings].sort((a, b) => b.score - a.score)[0];
    const verb = enforcedDecision === 'BLOCK' ? 'would block' : 'would hold for approval';
    summary = `Audit mode (${verb}, risk ${riskScore}/100): ${top?.title ?? 'policy threshold exceeded'}.`;
  } else if (decision === 'BLOCK') {
    const top = [...findings].sort((a, b) => b.score - a.score)[0];
    summary = `Blocked "${input.toolName}" (risk ${riskScore}/100): ${top?.title ?? 'exceeded risk threshold'}.`;
  } else if (decision === 'REQUIRE_APPROVAL') {
    const top = [...findings].sort((a, b) => b.score - a.score)[0];
    summary = `Held "${input.toolName}" for human approval (risk ${riskScore}/100): ${top?.title ?? 'privileged tool call'}.`;
  }

  const latencyMs = Math.max(0.1, Number((performance.now() - start).toFixed(2)));

  return {
    id: `ev_${globalThis.crypto.randomUUID().slice(0, 10)}`,
    timestamp: new Date().toISOString(),
    toolName: input.toolName,
    decision,
    wouldDecision,
    riskScore,
    latencyMs,
    summary,
    findings: findings.sort((a, b) => b.score - a.score),
    decodedPayloads,
    taint,
    policyMode: policy.mode,
  };
}
