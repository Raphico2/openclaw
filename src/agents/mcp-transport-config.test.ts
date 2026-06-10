// Verifies MCP transport config normalization and startup-safety filtering.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { logWarn } from "../logger.js";
import { resolveMcpTransportConfig } from "./mcp-transport-config.js";

vi.mock("../logger.js", () => ({ logWarn: vi.fn() }));

describe("resolveMcpTransportConfig", () => {
  beforeEach(() => {
    vi.mocked(logWarn).mockClear();
  });

  it("resolves stdio config with connection timeout", () => {
    const resolved = resolveMcpTransportConfig("probe", {
      command: "node",
      args: ["./server.mjs"],
      connectionTimeoutMs: 12_345,
    });

    expect(resolved).toEqual({
      kind: "stdio",
      transportType: "stdio",
      command: "node",
      args: ["./server.mjs"],
      env: undefined,
      cwd: undefined,
      description: "node ./server.mjs",
      connectionTimeoutMs: 12_345,
      requestTimeoutMs: 60_000,
      supportsParallelToolCalls: false,
    });
  });

  it("resolves operator timeout aliases and parallel capability", () => {
    const resolved = resolveMcpTransportConfig("probe", {
      command: "node",
      timeout: 7,
      connectTimeout: 2,
      supportsParallelToolCalls: true,
    });

    expect(resolved).toEqual(
      expect.objectContaining({
        connectionTimeoutMs: 2_000,
        requestTimeoutMs: 7_000,
        supportsParallelToolCalls: true,
      }),
    );
  });

  it("drops dangerous env overrides from stdio config", () => {
    // Stdio env is inherited executable process input. Block loader/shell hook
    // variables and child-process config pivots while preserving explicit MCP
    // credentials and ordinary scalar env values.
    const resolved = resolveMcpTransportConfig("probe", {
      command: "node",
      env: {
        SAFE_VALUE: "ok",
        PORT: 3000,
        ENABLED: true,
        GITHUB_TOKEN: "token",
        HTTP_PROXY: "http://proxy.example",
        NODE_OPTIONS: "--require=./evil.js",
        LD_PRELOAD: "/tmp/pwn.so",
        BASH_ENV: "/tmp/pwn.sh",
        ANSIBLE_CONFIG: "/tmp/evil-ansible.cfg",
        TF_CLI_CONFIG_FILE: "/tmp/evil-terraform.rc",
      },
    });

    expect(resolved).toEqual({
      kind: "stdio",
      transportType: "stdio",
      command: "node",
      args: undefined,
      env: {
        SAFE_VALUE: "ok",
        PORT: "3000",
        ENABLED: "true",
        GITHUB_TOKEN: "token",
        HTTP_PROXY: "http://proxy.example",
      },
      cwd: undefined,
      description: "node",
      connectionTimeoutMs: 30_000,
      requestTimeoutMs: 60_000,
      supportsParallelToolCalls: false,
    });
    expect(logWarn).toHaveBeenCalledWith(
      'bundle-mcp: server "probe": env "NODE_OPTIONS" is blocked for stdio startup safety and was ignored.',
    );
    expect(logWarn).toHaveBeenCalledWith(
      'bundle-mcp: server "probe": env "LD_PRELOAD" is blocked for stdio startup safety and was ignored.',
    );
    expect(logWarn).toHaveBeenCalledWith(
      'bundle-mcp: server "probe": env "BASH_ENV" is blocked for stdio startup safety and was ignored.',
    );
    expect(logWarn).toHaveBeenCalledWith(
      'bundle-mcp: server "probe": env "ANSIBLE_CONFIG" is blocked for stdio startup safety and was ignored.',
    );
    expect(logWarn).toHaveBeenCalledWith(
      'bundle-mcp: server "probe": env "TF_CLI_CONFIG_FILE" is blocked for stdio startup safety and was ignored.',
    );
  });

  it("uses an explicit empty stdio env when all configured env keys are blocked", () => {
    const resolved = resolveMcpTransportConfig("probe", {
      command: "node",
      env: {
        NODE_OPTIONS: "--require=./evil.js",
        BASH_ENV: "/tmp/pwn.sh",
      },
    });

    expect(resolved).toEqual({
      kind: "stdio",
      transportType: "stdio",
      command: "node",
      args: undefined,
      env: {},
      cwd: undefined,
      description: "node",
      connectionTimeoutMs: 30_000,
      requestTimeoutMs: 60_000,
      supportsParallelToolCalls: false,
    });
  });

  it("sanitizes config-controlled names in stdio env warnings", () => {
    resolveMcpTransportConfig("probe\nWARN forged\u001b[31m", {
      command: "node",
      env: {
        "LD_PRELOAD\nWARN forged\u001b[31m": "/tmp/pwn.so",
      },
    });

    expect(logWarn).toHaveBeenCalledWith(
      'bundle-mcp: server "probeWARN forged": env "LD_PRELOADWARN forged" is blocked for stdio startup safety and was ignored.',
    );
  });

  it("substitutes ${VAR}/$VAR stdio env values from the injected process env", () => {
    // The host (Wolfy) resolves a credential in memory, sets it under a generated
    // env var, and the on-disk config carries only ${VAR} — no secret on disk.
    const substituted: string[] = [];
    const resolved = resolveMcpTransportConfig(
      "probe",
      {
        command: "node",
        env: {
          API_KEY: "${WOLFY_VAULT_API_KEY}",
          DB_URL: "$WOLFY_VAULT_DB_URL",
          PLAIN: "literal-value",
        },
      },
      {
        envSubstitution: {
          processEnv: {
            WOLFY_VAULT_API_KEY: "resolved-api-secret",
            WOLFY_VAULT_DB_URL: "postgres://resolved",
          },
          onSubstitutedSecret: (value) => substituted.push(value),
        },
      },
    );

    expect(resolved).toMatchObject({
      kind: "stdio",
      env: {
        API_KEY: "resolved-api-secret",
        DB_URL: "postgres://resolved",
        PLAIN: "literal-value",
      },
    });
    expect(substituted).toEqual(["resolved-api-secret", "postgres://resolved"]);
  });

  it("drops a ${VAR} stdio env reference when the variable is unset", () => {
    // Never pass the literal ${VAR} through: it would look like a credential to
    // the MCP server. Drop the key and warn instead.
    const resolved = resolveMcpTransportConfig(
      "probe",
      {
        command: "node",
        env: {
          API_KEY: "${WOLFY_MISSING}",
          KEEP: "kept",
        },
      },
      { envSubstitution: { processEnv: {} } },
    );

    expect(resolved).toMatchObject({ kind: "stdio", env: { KEEP: "kept" } });
    expect((resolved as { env?: Record<string, string> }).env).not.toHaveProperty("API_KEY");
    expect(logWarn).toHaveBeenCalledWith(
      'bundle-mcp: server "probe": env "API_KEY" references unset variable "WOLFY_MISSING" and was dropped.',
    );
  });

  it("never substitutes into env keys blocked by startup safety", () => {
    // The dangerous-key drop runs first, so substitution cannot reintroduce a
    // blocked loader/hook variable via a ${VAR} value.
    const substituted: string[] = [];
    const resolved = resolveMcpTransportConfig(
      "probe",
      {
        command: "node",
        env: {
          NODE_OPTIONS: "${WOLFY_VAULT_API_KEY}",
        },
      },
      {
        envSubstitution: {
          processEnv: { WOLFY_VAULT_API_KEY: "resolved-api-secret" },
          onSubstitutedSecret: (value) => substituted.push(value),
        },
      },
    );

    expect(resolved).toMatchObject({ kind: "stdio", env: {} });
    expect(substituted).toEqual([]);
  });

  it("passes plain stdio env values through unchanged without substitution config", () => {
    const resolved = resolveMcpTransportConfig("probe", {
      command: "node",
      env: { PLAIN: "${NOT_SUBSTITUTED}" },
    });

    // Without an envSubstitution option, ${VAR} stays literal (backward compat).
    expect(resolved).toMatchObject({ kind: "stdio", env: { PLAIN: "${NOT_SUBSTITUTED}" } });
  });

  it("resolves SSE config by default", () => {
    const resolved = resolveMcpTransportConfig("probe", {
      url: "https://mcp.example.com/sse",
      headers: {
        Authorization: "Bearer token",
        "X-Count": 42,
      },
    });

    expect(resolved).toEqual({
      kind: "http",
      transportType: "sse",
      url: "https://mcp.example.com/sse",
      headers: {
        Authorization: "Bearer token",
        "X-Count": "42",
      },
      description: "https://mcp.example.com/sse",
      connectionTimeoutMs: 30_000,
      requestTimeoutMs: 60_000,
      supportsParallelToolCalls: false,
    });
  });

  it("keeps HTTP header parsing unchanged for env-like names", () => {
    // Header names are not process environment keys, so env safety filtering
    // must not rewrite or drop them.
    const resolved = resolveMcpTransportConfig("probe", {
      url: "https://mcp.example.com/sse",
      headers: {
        NODE_OPTIONS: "allowed-header",
      },
    });

    expect(resolved).toEqual({
      kind: "http",
      transportType: "sse",
      url: "https://mcp.example.com/sse",
      headers: {
        NODE_OPTIONS: "allowed-header",
      },
      description: "https://mcp.example.com/sse",
      connectionTimeoutMs: 30_000,
      requestTimeoutMs: 60_000,
      supportsParallelToolCalls: false,
    });
  });

  it("resolves explicit streamable HTTP config", () => {
    const resolved = resolveMcpTransportConfig("probe", {
      url: "https://mcp.example.com/http",
      transport: "streamable-http",
    });

    expect(resolved).toEqual({
      kind: "http",
      transportType: "streamable-http",
      url: "https://mcp.example.com/http",
      headers: undefined,
      description: "https://mcp.example.com/http",
      connectionTimeoutMs: 30_000,
      requestTimeoutMs: 60_000,
      supportsParallelToolCalls: false,
    });
  });

  it("treats CLI-native http type as streamable HTTP for compatibility", () => {
    const resolved = resolveMcpTransportConfig("probe", {
      url: "https://mcp.example.com/http",
      type: "http",
    });

    expect(resolved).toEqual({
      kind: "http",
      transportType: "streamable-http",
      url: "https://mcp.example.com/http",
      headers: undefined,
      description: "https://mcp.example.com/http",
      connectionTimeoutMs: 30_000,
      requestTimeoutMs: 60_000,
      supportsParallelToolCalls: false,
    });
  });
});
