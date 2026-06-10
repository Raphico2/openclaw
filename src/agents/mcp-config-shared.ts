/**
 * Shared MCP config coercion helpers.
 *
 * MCP transport setup uses these functions to normalize loose JSON config into
 * string records/arrays while dropping unsafe host environment variables.
 */
import {
  isDangerousHostEnvVarName,
  isDangerousHostInheritedEnvVarName,
  normalizeEnvVarKey,
} from "../infra/host-env-security.js";

const MCP_EXPLICIT_CREDENTIAL_ENV_KEYS = new Set([
  // Explicit MCP server credentials are operator-configured auth inputs, not
  // inherited host config pivots. If policy adds credential keys, add only
  // direct credentials here; keep loader/search/config pivots blocked.
  "AMQP_URL",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SECURITY_TOKEN",
  "AWS_SESSION_TOKEN",
  "AZURE_CLIENT_ID",
  "AZURE_CLIENT_SECRET",
  "DATABASE_URL",
  "GH_TOKEN",
  "GITHUB_TOKEN",
  "GITLAB_TOKEN",
  "MONGODB_URI",
  "NODE_AUTH_TOKEN",
  "NPM_TOKEN",
  "REDIS_URL",
]);

function isDangerousMcpStdioEnvVarName(rawKey: string): boolean {
  if (isDangerousHostEnvVarName(rawKey)) {
    return true;
  }
  const key = normalizeEnvVarKey(rawKey);
  if (!key || MCP_EXPLICIT_CREDENTIAL_ENV_KEYS.has(key.toUpperCase())) {
    return false;
  }
  return isDangerousHostInheritedEnvVarName(key);
}

/** Returns whether a value is a plain MCP config record. */
export function isMcpConfigRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// A whole-value reference: `${VAR}` or `$VAR`. Only a value that is *exactly* a
// single reference is substituted. Embedded references (`prefix-${VAR}`) are not
// resolved so a literal config value can never partially expose process env, and
// so a value that merely contains `$` passes through unchanged.
const MCP_ENV_VAR_REFERENCE = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$|^\$([A-Za-z_][A-Za-z0-9_]*)$/;

export type McpEnvSubstitution = {
  /** Process env the host (Wolfy) injected resolved credentials into. */
  processEnv: Record<string, string | undefined>;
  /** Receives every resolved value so it can be redacted from tool output. */
  onSubstitutedSecret?: (value: string) => void;
  /** Reports a `${VAR}` reference whose var is unset (the key is dropped). */
  onUnresolvedReference?: (key: string, varName: string) => void;
};

type McpEnvValueResolution =
  | { kind: "literal"; value: string }
  | { kind: "substituted"; value: string }
  | { kind: "unresolved"; varName: string };

/**
 * Resolves one MCP env config value. A whole-value `${VAR}`/`$VAR` reference is
 * replaced with `processEnv[VAR]`; an unset reference is dropped (never sent as
 * the literal `${VAR}`, which would look like a credential to the MCP server).
 * Plain values pass through unchanged for backward compatibility.
 */
function resolveMcpEnvValue(
  value: string,
  substitution: McpEnvSubstitution | undefined,
): McpEnvValueResolution {
  if (!substitution) {
    return { kind: "literal", value };
  }
  const match = MCP_ENV_VAR_REFERENCE.exec(value);
  if (!match) {
    return { kind: "literal", value };
  }
  const varName = match[1] ?? match[2] ?? "";
  const resolved = substitution.processEnv[varName];
  if (typeof resolved !== "string") {
    return { kind: "unresolved", varName };
  }
  return { kind: "substituted", value: resolved };
}

function toMcpFilteredStringRecord(
  value: unknown,
  options?: {
    onDroppedEntry?: (key: string, value: unknown) => void;
    preserveEmptyWhenKeysDropped?: boolean;
    shouldDropKey?: (key: string) => boolean;
    substitution?: McpEnvSubstitution;
  },
): Record<string, string> | undefined {
  if (!isMcpConfigRecord(value)) {
    return undefined;
  }
  let droppedByKey = false;
  const entries = Object.entries(value)
    .map(([key, entry]) => {
      if (options?.shouldDropKey?.(key)) {
        droppedByKey = true;
        // Preserve the distinction between empty config and keys dropped for safety.
        options?.onDroppedEntry?.(key, entry);
        return null;
      }
      if (typeof entry === "string") {
        const resolution = resolveMcpEnvValue(entry, options?.substitution);
        if (resolution.kind === "unresolved") {
          // An unset `${VAR}` reference is dropped, never passed through as the
          // literal placeholder. Surface it so config drift is visible.
          droppedByKey = true;
          options?.substitution?.onUnresolvedReference?.(key, resolution.varName);
          return null;
        }
        if (resolution.kind === "substituted") {
          options?.substitution?.onSubstitutedSecret?.(resolution.value);
        }
        return [key, resolution.value] as const;
      }
      if (typeof entry === "number" || typeof entry === "boolean") {
        return [key, String(entry)] as const;
      }
      options?.onDroppedEntry?.(key, entry);
      return null;
    })
    .filter((entry): entry is readonly [string, string] => entry !== null);
  if (entries.length === 0 && droppedByKey && options?.preserveEmptyWhenKeysDropped) {
    return {};
  }
  return entries.length > 0 ? Object.fromEntries(entries) : undefined;
}

/** Coerces string/number/boolean entries from a config object into strings. */
export function toMcpStringRecord(
  value: unknown,
  options?: { onDroppedEntry?: (key: string, value: unknown) => void },
): Record<string, string> | undefined {
  return toMcpFilteredStringRecord(value, options);
}

/**
 * Coerces MCP env config while dropping dangerous inherited host env names.
 *
 * When `substitution` is provided, a whole-value `${VAR}`/`$VAR` env value is
 * replaced with the matching `processEnv` value (so the host can inject a
 * resolved credential by env var while only `${VAR}` lives on disk). The
 * dangerous-key drop runs first, so substitution never bypasses the env
 * allowlist. Plain values pass through unchanged.
 */
export function toMcpEnvRecord(
  value: unknown,
  options?: {
    onDroppedEntry?: (key: string, value: unknown) => void;
    substitution?: McpEnvSubstitution;
  },
): Record<string, string> | undefined {
  return toMcpFilteredStringRecord(value, {
    ...options,
    preserveEmptyWhenKeysDropped: true,
    shouldDropKey: (key) => isDangerousMcpStdioEnvVarName(key),
  });
}

/** Coerces an MCP string-array config value, dropping non-string entries. */
export function toMcpStringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const entries = value.filter((entry): entry is string => typeof entry === "string");
  return entries.length > 0 ? entries : [];
}
