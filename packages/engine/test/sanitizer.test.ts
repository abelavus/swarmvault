import { describe, expect, it } from "vitest";
import { sanitizeContent } from "../src/sanitizer.js";

describe("sanitizeContent", () => {
  // -------------------------------------------------------------------------
  // API Keys
  // -------------------------------------------------------------------------
  describe("api_keys", () => {
    it("redacts OpenAI-style sk- keys", () => {
      const input = "My key is sk-abc123def456ghi789jkl012mno345pqr678";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:api-key]");
      expect(result.sanitized).not.toContain("sk-abc123");
      expect(result.redactionCount).toBe(1);
    });

    it("redacts sk-proj- keys", () => {
      const input = "key: sk-proj-abcdefghij1234567890_extra_stuff";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:api-key]");
      expect(result.redactionCount).toBeGreaterThanOrEqual(1);
    });

    it("redacts GitHub personal access tokens (ghp_)", () => {
      const input = "token = ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:github-token]");
      expect(result.redactionCount).toBeGreaterThanOrEqual(1);
    });

    it("redacts GitHub OAuth tokens (gho_)", () => {
      const input = "gho_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:github-token]");
    });

    it("redacts AWS access keys (AKIA...)", () => {
      const input = "aws_key = AKIAIOSFODNN7EXAMPLE";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:aws-access-key]");
      expect(result.sanitized).not.toContain("AKIAIOSFODNN7EXAMPLE");
    });

    it("redacts Google API keys (AIza...)", () => {
      const input = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:google-api-key]");
    });

    it("redacts Slack tokens (xoxb-)", () => {
      const input = "slack: xoxb-1234567890-abcdefghijklm";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:slack-token]");
    });

    it("redacts Bearer tokens", () => {
      const input = "Authorization: Bearer eyABCDEFGHIJKLMNOPQRSTUVWX";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:");
      expect(result.sanitized).not.toContain("eyABCDEF");
    });

    it("redacts Stripe live keys", () => {
      const input = "sk_live_" + "a".repeat(24);
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:stripe-key]");
    });
  });

  // -------------------------------------------------------------------------
  // Private Keys
  // -------------------------------------------------------------------------
  describe("private_keys", () => {
    it("redacts RSA private key PEM blocks", () => {
      const input = `Some text
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGa
base64contenthere==
-----END RSA PRIVATE KEY-----
More text`;
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:private-key]");
      expect(result.sanitized).not.toContain("MIIEowI");
      expect(result.sanitized).toContain("Some text");
      expect(result.sanitized).toContain("More text");
    });

    it("redacts generic private key PEM blocks", () => {
      const input = `-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBg
-----END PRIVATE KEY-----`;
      const result = sanitizeContent(input);
      expect(result.sanitized).toBe("[REDACTED:private-key]");
    });

    it("redacts EC private key PEM blocks", () => {
      const input = `-----BEGIN EC PRIVATE KEY-----
MHQCAQEEIBkg
-----END EC PRIVATE KEY-----`;
      const result = sanitizeContent(input);
      expect(result.sanitized).toBe("[REDACTED:private-key]");
    });
  });

  // -------------------------------------------------------------------------
  // Certificates
  // -------------------------------------------------------------------------
  describe("certificates", () => {
    it("redacts certificate PEM blocks", () => {
      const input = `-----BEGIN CERTIFICATE-----
MIIDXTCCAkWgAwIBAgIJAJC1HiIAZAiU
-----END CERTIFICATE-----`;
      const result = sanitizeContent(input);
      expect(result.sanitized).toBe("[REDACTED:certificate]");
    });
  });

  // -------------------------------------------------------------------------
  // Secrets
  // -------------------------------------------------------------------------
  describe("secrets", () => {
    it("redacts password assignments with quotes", () => {
      const input = `password: "my-super-secret-pw123"`;
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:secret-value]");
      expect(result.sanitized).not.toContain("my-super-secret-pw123");
    });

    it("redacts client_secret assignments", () => {
      const input = `client_secret = "abcdefghijklmnop"`;
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:secret-value]");
    });

    it("redacts api_secret without quotes", () => {
      const input = `api_secret=longSecretValue1234567890`;
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:secret-value]");
    });

    it("redacts auth_token assignments", () => {
      const input = `auth_token: 'someVeryLongTokenHere123'`;
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:secret-value]");
    });
  });

  // -------------------------------------------------------------------------
  // Emails
  // -------------------------------------------------------------------------
  describe("emails", () => {
    it("redacts real email addresses", () => {
      const input = "Contact john.doe@company.com for details.";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:email]");
      expect(result.sanitized).not.toContain("john.doe@company.com");
    });

    it("preserves example.com emails", () => {
      const input = "Send to test@example.com for testing.";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("test@example.com");
      expect(result.redactionCount).toBe(0);
    });

    it("preserves example.org emails", () => {
      const input = "user@example.org";
      const result = sanitizeContent(input);
      expect(result.sanitized).toBe("user@example.org");
    });

    it("redacts multiple emails in one string", () => {
      const input = "CC: alice@corp.io and bob@corp.io";
      const result = sanitizeContent(input);
      expect(result.redactionCount).toBe(2);
    });
  });

  // -------------------------------------------------------------------------
  // Phone numbers
  // -------------------------------------------------------------------------
  describe("phone_numbers", () => {
    it("redacts US phone numbers", () => {
      const input = "Call me at (555) 123-4567";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:phone-number]");
    });

    it("redacts international phone numbers with +", () => {
      const input = "Phone: +1-555-123-4567";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:phone-number]");
    });

    it("redacts phone with dots separator", () => {
      const input = "Tel: 555.123.4567";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:phone-number]");
    });
  });

  // -------------------------------------------------------------------------
  // Government IDs
  // -------------------------------------------------------------------------
  describe("government_ids", () => {
    it("redacts US SSN patterns", () => {
      const input = "SSN: 123-45-6789";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:ssn]");
      expect(result.sanitized).not.toContain("123-45-6789");
    });
  });

  // -------------------------------------------------------------------------
  // Connection strings
  // -------------------------------------------------------------------------
  describe("connection_strings", () => {
    it("redacts MongoDB connection strings with passwords", () => {
      const input = "mongodb://admin:p4ssw0rd@mongo.host.com:27017/mydb";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:connection-string]");
      expect(result.sanitized).not.toContain("p4ssw0rd");
    });

    it("redacts PostgreSQL connection strings", () => {
      const input = "postgresql://user:secret@db.example.io:5432/production";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:connection-string]");
    });

    it("redacts Redis connection strings", () => {
      const input = "redis://default:mypass@cache.example.io:6379";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:connection-string]");
    });

    it("redacts JDBC connection strings with password param", () => {
      const input = "jdbc:mysql://host:3306/db?user=admin&password=secret123";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:jdbc-connection-string]");
    });
  });

  // -------------------------------------------------------------------------
  // JWT tokens
  // -------------------------------------------------------------------------
  describe("jwt_tokens", () => {
    it("redacts JWT tokens", () => {
      const input =
        "token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("[REDACTED:jwt-token]");
      expect(result.sanitized).not.toContain("eyJhbGci");
    });
  });

  // -------------------------------------------------------------------------
  // Options
  // -------------------------------------------------------------------------
  describe("options", () => {
    it("respects category filter — only redacts selected categories", () => {
      const input = "email: john@corp.com, key: sk-abcdefghijklmnopqrstuvwx";
      const result = sanitizeContent(input, { categories: ["emails"] });
      expect(result.sanitized).toContain("[REDACTED:email]");
      // API key should NOT be redacted when only emails category is selected
      expect(result.sanitized).toContain("sk-abcdefghijklmnopqrstuvwx");
    });

    it("supports custom patterns", () => {
      const input = "Internal ref: PROJ-SECRET-12345";
      const result = sanitizeContent(input, {
        customPatterns: [{ pattern: /PROJ-SECRET-\d+/g, label: "internal-ref" }]
      });
      expect(result.sanitized).toContain("[REDACTED:internal-ref]");
    });

    it("respects allowlist", () => {
      const input = "Contact support@company.com for help.";
      const result = sanitizeContent(input, { allowlist: ["support@company.com"] });
      expect(result.sanitized).toContain("support@company.com");
      expect(result.redactionCount).toBe(0);
    });
  });

  // -------------------------------------------------------------------------
  // False positive resistance
  // -------------------------------------------------------------------------
  describe("false positive resistance", () => {
    it("does not redact UUIDs", () => {
      const input = "id: 550e8400-e29b-41d4-a716-446655440000";
      const result = sanitizeContent(input);
      expect(result.sanitized).toContain("550e8400-e29b-41d4-a716-446655440000");
    });

    it("does not redact short values that look like keys but are too short", () => {
      const input = "sk-short";
      const result = sanitizeContent(input);
      expect(result.sanitized).toBe("sk-short");
    });

    it("does not redact example.com email addresses", () => {
      const input = "user@example.com and admin@example.net";
      const result = sanitizeContent(input);
      expect(result.sanitized).toBe(input);
    });

    it("preserves normal text without false positives", () => {
      const input = "The quick brown fox jumps over the lazy dog. Version 2.3.1 released today.";
      const result = sanitizeContent(input);
      expect(result.sanitized).toBe(input);
      expect(result.redactionCount).toBe(0);
    });
  });

  // -------------------------------------------------------------------------
  // Multiple redactions
  // -------------------------------------------------------------------------
  describe("multiple redactions", () => {
    it("handles content with multiple sensitive values", () => {
      const input = `Config:
  api_key: sk-abcdefghijklmnopqrstuvwxyz1234
  db_url: mongodb://user:pass@host.com:27017/db
  admin_email: admin@company.com`;
      const result = sanitizeContent(input);
      expect(result.redactionCount).toBeGreaterThanOrEqual(3);
      expect(result.sanitized).not.toContain("sk-abcdef");
      expect(result.sanitized).not.toContain("admin@company.com");
    });
  });

  // -------------------------------------------------------------------------
  // Edge cases
  // -------------------------------------------------------------------------
  describe("edge cases", () => {
    it("handles empty string", () => {
      const result = sanitizeContent("");
      expect(result.sanitized).toBe("");
      expect(result.redactionCount).toBe(0);
    });

    it("handles content with no sensitive data", () => {
      const input = "This is a normal markdown document about software architecture.";
      const result = sanitizeContent(input);
      expect(result.sanitized).toBe(input);
      expect(result.redactionCount).toBe(0);
    });
  });
});
