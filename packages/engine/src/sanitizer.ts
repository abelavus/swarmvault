/**
 * Content sanitizer — strips PII, API keys, private keys, certificates,
 * secrets, tokens, and other sensitive data from text content.
 *
 * Designed as a reusable module applicable to any ingested content.
 */

export type SanitizeCategory =
  | "api_keys"
  | "private_keys"
  | "certificates"
  | "secrets"
  | "emails"
  | "phone_numbers"
  | "government_ids"
  | "connection_strings"
  | "jwt_tokens";

export interface SanitizeOptions {
  /** Which categories to redact. Default: all */
  categories?: SanitizeCategory[];
  /** Additional custom regex patterns to redact */
  customPatterns?: Array<{ pattern: RegExp; label: string }>;
  /** Allowlist of literal values to skip */
  allowlist?: string[];
}

export interface SanitizeRedaction {
  category: SanitizeCategory | "custom";
  offset: number;
  length: number;
  label: string;
}

export interface SanitizeResult {
  sanitized: string;
  redactions: SanitizeRedaction[];
  redactionCount: number;
}

interface PatternRule {
  category: SanitizeCategory;
  pattern: RegExp;
  label: string;
}

// ---------------------------------------------------------------------------
// Pattern definitions
// ---------------------------------------------------------------------------

const PEM_PRIVATE_KEY_RE =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g;
const PEM_CERTIFICATE_RE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

const API_KEY_PATTERNS: PatternRule[] = [
  { category: "api_keys", pattern: /\bsk-[A-Za-z0-9]{20,}\b/g, label: "api-key" },
  { category: "api_keys", pattern: /\bsk-proj-[A-Za-z0-9_-]{20,}\b/g, label: "api-key" },
  { category: "api_keys", pattern: /\bghp_[A-Za-z0-9]{36,}\b/g, label: "github-token" },
  { category: "api_keys", pattern: /\bgho_[A-Za-z0-9]{36,}\b/g, label: "github-token" },
  { category: "api_keys", pattern: /\bghs_[A-Za-z0-9]{36,}\b/g, label: "github-token" },
  { category: "api_keys", pattern: /\bghr_[A-Za-z0-9]{36,}\b/g, label: "github-token" },
  { category: "api_keys", pattern: /\bAKIA[0-9A-Z]{16}\b/g, label: "aws-access-key" },
  { category: "api_keys", pattern: /\bAIza[A-Za-z0-9_-]{35}\b/g, label: "google-api-key" },
  { category: "api_keys", pattern: /\bxox[bpars]-[A-Za-z0-9-]{10,}\b/g, label: "slack-token" },
  { category: "api_keys", pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, label: "sendgrid-key" },
  { category: "api_keys", pattern: /\brk_live_[A-Za-z0-9]{24,}\b/g, label: "stripe-key" },
  { category: "api_keys", pattern: /\bsk_live_[A-Za-z0-9]{24,}\b/g, label: "stripe-key" }
];

const SECRET_ASSIGNMENT_PATTERNS: PatternRule[] = [
  {
    category: "secrets",
    pattern:
      /(?:password|passwd|secret|api_?secret|client_?secret|private_?key|auth_?token|access_?token)\s*[:=]\s*["']([^"'\s]{8,})["']/gi,
    label: "secret-value"
  },
  {
    category: "secrets",
    pattern: /(?:password|passwd|secret|api_?secret|client_?secret|private_?key|auth_?token|access_?token)\s*[:=]\s*([^\s,;}{)]{8,})/gi,
    label: "secret-value"
  }
];

const BEARER_TOKEN_RE: PatternRule = {
  category: "api_keys",
  pattern: /Bearer\s+[A-Za-z0-9_-]{20,}/g,
  label: "bearer-token"
};

const EMAIL_RE: PatternRule = {
  category: "emails",
  pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
  label: "email"
};

const SAFE_EMAIL_DOMAINS = new Set(["example.com", "example.org", "example.net", "test.com", "localhost", "users.noreply.github.com"]);

const PHONE_RE: PatternRule = {
  category: "phone_numbers",
  pattern: /(?<![0-9a-fA-F-])(?:\+?[1-9]\d{0,2}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?![0-9a-fA-F-])/g,
  label: "phone-number"
};

const SSN_RE: PatternRule = {
  category: "government_ids",
  pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
  label: "ssn"
};

const CONNECTION_STRING_PATTERNS: PatternRule[] = [
  {
    category: "connection_strings",
    pattern: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mssql|redis|amqp|amqps):\/\/[^\s"'`<>]+@[^\s"'`<>]+/gi,
    label: "connection-string"
  },
  {
    category: "connection_strings",
    pattern: /jdbc:[a-z]+:\/\/[^\s"'`<>]*(?:password|pwd)=[^\s"'`<>&]+/gi,
    label: "jdbc-connection-string"
  }
];

const JWT_RE: PatternRule = {
  category: "jwt_tokens",
  pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  label: "jwt-token"
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function isSafeEmail(value: string): boolean {
  const domain = value.split("@")[1]?.toLowerCase();
  return domain ? SAFE_EMAIL_DOMAINS.has(domain) : false;
}

// ---------------------------------------------------------------------------
// Core sanitization
// ---------------------------------------------------------------------------

interface CollectedRedaction {
  category: SanitizeCategory | "custom";
  offset: number;
  length: number;
  label: string;
  original: string;
}

function collectPemRedactions(content: string, category: SanitizeCategory, regex: RegExp, label: string): CollectedRedaction[] {
  const re = new RegExp(regex.source, regex.flags);
  return Array.from(content.matchAll(re)).map((match) => ({
    category,
    offset: match.index!,
    length: match[0].length,
    label,
    original: match[0]
  }));
}

function collectPatternRedactions(
  content: string,
  rules: PatternRule[],
  enabledCategories: Set<SanitizeCategory>,
  allowSet: Set<string>
): CollectedRedaction[] {
  const redactions: CollectedRedaction[] = [];
  for (const rule of rules) {
    if (!enabledCategories.has(rule.category)) {
      continue;
    }
    const re = new RegExp(rule.pattern.source, rule.pattern.flags);
    for (const match of content.matchAll(re)) {
      const value = match[0];
      if (allowSet.has(value)) {
        continue;
      }
      if (rule.category === "emails" && isSafeEmail(value)) {
        continue;
      }
      redactions.push({
        category: rule.category,
        offset: match.index!,
        length: value.length,
        label: rule.label,
        original: value
      });
    }
  }
  return redactions;
}

function deduplicateRedactions(redactions: CollectedRedaction[]): CollectedRedaction[] {
  redactions.sort((a, b) => a.offset - b.offset || b.length - a.length);
  const result: CollectedRedaction[] = [];
  let lastEnd = -1;
  for (const r of redactions) {
    if (r.offset < lastEnd) {
      continue;
    }
    result.push(r);
    lastEnd = r.offset + r.length;
  }
  return result;
}

function applyRedactions(content: string, redactions: CollectedRedaction[]): string {
  if (redactions.length === 0) {
    return content;
  }
  const parts: string[] = [];
  let cursor = 0;
  for (const r of redactions) {
    if (r.offset > cursor) {
      parts.push(content.slice(cursor, r.offset));
    }
    parts.push(`[REDACTED:${r.label}]`);
    cursor = r.offset + r.length;
  }
  if (cursor < content.length) {
    parts.push(content.slice(cursor));
  }
  return parts.join("");
}

const ALL_CATEGORIES: SanitizeCategory[] = [
  "api_keys",
  "private_keys",
  "certificates",
  "secrets",
  "emails",
  "phone_numbers",
  "government_ids",
  "connection_strings",
  "jwt_tokens"
];

export function sanitizeContent(content: string, options?: SanitizeOptions): SanitizeResult {
  const enabledCategories = new Set<SanitizeCategory>(options?.categories ?? ALL_CATEGORIES);
  const allowSet = new Set<string>(options?.allowlist ?? []);

  const allRedactions: CollectedRedaction[] = [];

  // PEM blocks (multiline — must be checked first)
  if (enabledCategories.has("private_keys")) {
    allRedactions.push(...collectPemRedactions(content, "private_keys", PEM_PRIVATE_KEY_RE, "private-key"));
  }
  if (enabledCategories.has("certificates")) {
    allRedactions.push(...collectPemRedactions(content, "certificates", PEM_CERTIFICATE_RE, "certificate"));
  }

  // All single-line patterns
  const rules: PatternRule[] = [];

  if (enabledCategories.has("api_keys")) {
    rules.push(...API_KEY_PATTERNS, BEARER_TOKEN_RE);
  }
  if (enabledCategories.has("secrets")) {
    rules.push(...SECRET_ASSIGNMENT_PATTERNS);
  }
  if (enabledCategories.has("emails")) {
    rules.push(EMAIL_RE);
  }
  if (enabledCategories.has("phone_numbers")) {
    rules.push(PHONE_RE);
  }
  if (enabledCategories.has("government_ids")) {
    rules.push(SSN_RE);
  }
  if (enabledCategories.has("connection_strings")) {
    rules.push(...CONNECTION_STRING_PATTERNS);
  }
  if (enabledCategories.has("jwt_tokens")) {
    rules.push(JWT_RE);
  }

  allRedactions.push(...collectPatternRedactions(content, rules, enabledCategories, allowSet));

  // Custom patterns
  if (options?.customPatterns) {
    for (const custom of options.customPatterns) {
      const re = new RegExp(custom.pattern.source, custom.pattern.flags);
      for (const match of content.matchAll(re)) {
        const value = match[0];
        if (allowSet.has(value)) {
          continue;
        }
        allRedactions.push({
          category: "custom",
          offset: match.index!,
          length: value.length,
          label: custom.label,
          original: value
        });
      }
    }
  }

  const deduplicated = deduplicateRedactions(allRedactions);
  // Filter out allowlisted values
  const filtered = deduplicated.filter((r) => !allowSet.has(r.original));

  const sanitized = applyRedactions(content, filtered);

  return {
    sanitized,
    redactions: filtered.map((r) => ({
      category: r.category,
      offset: r.offset,
      length: r.length,
      label: r.label
    })),
    redactionCount: filtered.length
  };
}
