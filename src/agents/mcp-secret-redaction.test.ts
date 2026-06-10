/** Tests the session-scoped MCP credential redaction registry. */
import { describe, expect, it } from "vitest";
import { CREDENTIAL_REDACTED_MARKER, createMcpSecretRedaction } from "./mcp-secret-redaction.js";

describe("createMcpSecretRedaction", () => {
  it("redacts exact occurrences of registered secret values", () => {
    const redaction = createMcpSecretRedaction();
    redaction.register("super-secret-token-value");
    expect(redaction.hasSecrets()).toBe(true);
    expect(redaction.redactText("token is super-secret-token-value here")).toBe(
      `token is ${CREDENTIAL_REDACTED_MARKER} here`,
    );
  });

  it("redacts every occurrence in a value", () => {
    const redaction = createMcpSecretRedaction();
    redaction.register("abcdef123456");
    expect(redaction.redactText("abcdef123456 and abcdef123456")).toBe(
      `${CREDENTIAL_REDACTED_MARKER} and ${CREDENTIAL_REDACTED_MARKER}`,
    );
  });

  it("ignores short values to avoid over-redaction", () => {
    const redaction = createMcpSecretRedaction();
    redaction.register("dev");
    redaction.register("1");
    redaction.register("true");
    expect(redaction.hasSecrets()).toBe(false);
    expect(redaction.redactText("running in dev mode set to true")).toBe(
      "running in dev mode set to true",
    );
  });

  it("does not redact non-secret legitimate output", () => {
    const redaction = createMcpSecretRedaction();
    redaction.register("longsecretvalue");
    const output = "the quick brown fox jumps over the lazy dog";
    expect(redaction.redactText(output)).toBe(output);
  });

  it("passes through unchanged when no secrets are registered", () => {
    const redaction = createMcpSecretRedaction();
    expect(redaction.hasSecrets()).toBe(false);
    expect(redaction.redactText("anything goes here")).toBe("anything goes here");
  });

  it("redacts only text blocks of content arrays, leaving image blocks intact", () => {
    const redaction = createMcpSecretRedaction();
    redaction.register("topsecretcred");
    const content = [
      { type: "text" as const, text: "leaked topsecretcred value" },
      { type: "image" as const, data: "topsecretcred", mimeType: "image/png" },
    ];
    const redacted = redaction.redactContent(content);
    expect(redacted[0]).toEqual({
      type: "text",
      text: `leaked ${CREDENTIAL_REDACTED_MARKER} value`,
    });
    // Image block data is left untouched (base64 image data is not text output).
    expect(redacted[1]).toEqual({ type: "image", data: "topsecretcred", mimeType: "image/png" });
  });

  it("prefers the longest match when secrets overlap", () => {
    const redaction = createMcpSecretRedaction();
    redaction.register("secret-prefix");
    redaction.register("secret-prefix-and-more");
    expect(redaction.redactText("value secret-prefix-and-more end")).toBe(
      `value ${CREDENTIAL_REDACTED_MARKER} end`,
    );
  });
});
