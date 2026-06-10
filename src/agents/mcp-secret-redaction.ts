/**
 * Session-scoped registry of resolved MCP credential values.
 *
 * OpenClaw substitutes `${VAR}` MCP env values from its own process env at
 * launch time (see {@link toMcpEnvRecord}). OpenClaw is also the party that
 * feeds MCP tool output back to the LLM provider, so a tool that echoes an
 * injected credential would leak it to the provider. This registry remembers
 * the substituted values for one runtime and redacts exact occurrences from
 * tool/MCP output before it becomes a model-visible message.
 */

/** Marker written in place of a known credential value. */
export const CREDENTIAL_REDACTED_MARKER = "[CREDENTIAL_REDACTED]";

// Short values (tokens like "1", "true", "dev") collide with legitimate output
// and would over-redact. Only treat sufficiently long values as secrets.
const MIN_REDACTABLE_SECRET_LENGTH = 6;

type RedactableBlock = { type: string };

function isTextBlock(block: RedactableBlock): block is RedactableBlock & { text: string } {
  return block.type === "text" && typeof (block as { text?: unknown }).text === "string";
}

/** Tracks substituted MCP credential values and redacts them from tool output. */
export type McpSecretRedaction = {
  /** Record a resolved secret value so it can be redacted from later output. */
  register: (value: string | undefined) => void;
  /** Whether any redactable secret has been registered. */
  hasSecrets: () => boolean;
  /** Replace every exact occurrence of a known secret value with the marker. */
  redactText: (text: string) => string;
  /** Redact text blocks of a tool-result content array, leaving other blocks intact. */
  redactContent: <T extends RedactableBlock>(content: readonly T[]) => T[];
};

/** Creates a runtime-scoped secret redaction registry. */
export function createMcpSecretRedaction(): McpSecretRedaction {
  // Longest-first so overlapping secrets redact the broadest match deterministically.
  const secrets = new Set<string>();

  const register = (value: string | undefined): void => {
    if (typeof value !== "string" || value.length < MIN_REDACTABLE_SECRET_LENGTH) {
      return;
    }
    secrets.add(value);
  };

  const sortedSecrets = (): string[] =>
    [...secrets].sort((a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0));

  const redactText = (text: string): string => {
    if (secrets.size === 0 || !text) {
      return text;
    }
    let redacted = text;
    for (const secret of sortedSecrets()) {
      if (redacted.includes(secret)) {
        redacted = redacted.split(secret).join(CREDENTIAL_REDACTED_MARKER);
      }
    }
    return redacted;
  };

  const redactContent = <T extends RedactableBlock>(content: readonly T[]): T[] => {
    if (secrets.size === 0) {
      return [...content];
    }
    return content.map((block): T => {
      if (!isTextBlock(block)) {
        return block;
      }
      const redacted = redactText(block.text);
      if (redacted === block.text) {
        return block;
      }
      return { ...block, text: redacted };
    });
  };

  return {
    register,
    hasSecrets: () => secrets.size > 0,
    redactText,
    redactContent,
  };
}
