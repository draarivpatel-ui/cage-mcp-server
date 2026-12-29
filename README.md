# cage-mcp-server

This is a small server that gives an AI coding assistant ten security checks: file paths, HTTP headers, redirects, `.env` text, cookies, ZIP files, logs, CORS rules, JSON and source code. It runs on your computer, makes no network requests and uses no AI model.

It speaks the Model Context Protocol (MCP) over stdio. Each check comes from a published npm package: `sentinel-lint`, `pathcage`, `headersafe`, `redirectcage`, `envcage`, `cookiecage`, `zipcage`, `logcage`, `corscage` and `jsoncage`.

## Quick start

Node.js 18.18 or newer is required. For Claude Code:

```sh
claude mcp add cage-security -- npx -y cage-mcp-server@1.1.2
```

Other clients are under [MCP client configuration](#mcp-client-configuration). To try it without a client, send it two lines yourself:

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"example-client","version":"1.0.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"audit_json","arguments":{"json":"{\"__proto__\":{\"x\":1}}"}}}' \
  | npx -y cage-mcp-server@1.1.2
```

The second answer carries this in `structuredContent`:

```json
{
  "ok": false,
  "findings": [
    {
      "code": "JSONCAGE_PROTOTYPE_KEY",
      "message": "prototype pollution key rejected",
      "position": 1,
      "key": "__proto__"
    }
  ],
  "stats": {
    "bytes": 21,
    "maxDepthObserved": 2,
    "totalNodes": 3,
    "duplicateKeysFound": 0,
    "dangerousKeysFound": 1,
    "unsafeIntegersFound": 0,
    "loneSurrogatesFound": 0
  }
}
```

## Limits

- A clean result means the rules found nothing. It does not prove the code or setting is secure.
- `lint_security_code` uses the 97 rules of `sentinel-lint` 0.20.0. Depending on `filename`, they cover JavaScript, TypeScript, Python, HTML, Vue, Svelte, Terraform, GitHub Actions YAML, GitLab CI, CircleCI, Dockerfiles, Compose files, Kubernetes manifests and Helm charts, `package.json` and `.npmrc`, MCP config files and agent instruction files such as `AGENTS.md`. In any other file it only looks for hardcoded tokens. A bare `.yml` or `.yaml` name is checked as a GitHub workflow for compatibility, except `.gitlab-ci.yml`, which gets the GitLab CI rules. `filename` can be a portable relative path such as `k8s/deployment.yaml`, `charts/app/templates/pod.yaml` or `.circleci/config.yml` when a rule needs that path.
- For `lint_security_code`, `ok: true` means the scan ran. Read `findingsTotal` to see whether it found something.
- `lint_security_code` can take minutes on a Dockerfile or an agent instruction file with a line of hundreds of kilobytes. The server answers nothing else until it is done.
- `audit_path` looks only at the text of the path. It does not follow symlinks.
- `audit_env` judges values by the name of the key. It does not notice a password inside a `DATABASE_URL`.
- `redact_log` finds the secret shapes it knows, sensitive key names and the values you pass in `extraSecrets`. Read its output before you share it.
- Version 1.0.0 has a security fault in `redact_log` and gives different default answers. See the [changelog](CHANGELOG.md).

## Security model

- **Offline and deterministic:** the server makes no network requests and does not depend on a model, a cloud API or a remote scanner.
- **No command execution:** tool input is never evaluated, passed to a shell or executed as source. `lint_security_code` writes a snippet only so `sentinel-lint` can scan it as data.
- **Tightly bounded:** JSON-RPC frames are limited to 2 MiB, header text (excluding its terminating blank line) to 8 KiB, and every tool applies stricter input limits before calling a security package.
- **Prototype-pollution resistant:** `__proto__`, `constructor` and `prototype` keys are rejected in the JSON-RPC envelope before arguments are used. JSON text supplied as a string can still be audited for those keys by `audit_json`.
- **Filesystem minimization:** the server never reads or writes caller-selected host paths. For `lint_security_code`, the only filesystem writes are one private temporary scan directory and one mode-0600 source snippet beneath it, whose relative name can be selected only inside that directory. Both are removed in a `finally` block before the tool returns. ZIP archives are inspected in memory and never extracted.
- **Secret minimization:** dotenv values are never returned. Parsed Cookie values are redacted. Set-Cookie audit values are redacted. Use `redact_log` before putting potentially sensitive log data into a model transcript.
- **Fail-closed framing:** malformed JSON, invalid UTF-8, duplicate length headers, unsupported headers, oversized frames and prototype-pollution keys produce bounded JSON-RPC errors rather than process crashes.

## Run from source

```sh
npm ci
npm test
npm run smoke
node bin/cage-mcp-server.mjs
```

The process intentionally writes no startup banner. MCP clients own stdin and stdout. `--version` prints the version and `--help` a short help, and both end.

## MCP client configuration

The examples use the npm executable `cage-mcp-server@1.1.2`. Pinning the exact version prevents a future package release from being selected silently.

### Claude Code

CLI registration:

```sh
claude mcp add cage-security -- npx -y cage-mcp-server@1.1.2
```

Equivalent project-scoped `.mcp.json`:

```json
{
  "mcpServers": {
    "cage-security": {
      "command": "npx",
      "args": ["-y", "cage-mcp-server@1.1.2"]
    }
  }
}
```

### Codex CLI

CLI registration:

```sh
codex mcp add cage-security -- npx -y cage-mcp-server@1.1.2
```

Equivalent `~/.codex/config.toml` entry:

```toml
[mcp_servers.cage-security]
command = "npx"
args = ["-y", "cage-mcp-server@1.1.2"]
startup_timeout_sec = 10
tool_timeout_sec = 30
```

### Cursor

Add this server to the Cursor MCP configuration:

```json
{
  "mcpServers": {
    "cage-security": {
      "command": "npx",
      "args": ["-y", "cage-mcp-server@1.1.2"]
    }
  }
}
```

### Windsurf

Open the MCP config file from the Cascade MCP menu and add:

```json
{
  "mcpServers": {
    "cage-security": {
      "command": "npx",
      "args": ["-y", "cage-mcp-server@1.1.2"]
    }
  }
}
```

Refresh the MCP server list after saving.

## Tool reference

| MCP tool | Backing package | Purpose | Required input |
| --- | --- | --- | --- |
| `audit_path` | `pathcage` 1.2.0 | Lexically resolve a path inside an absolute root and report traversal, encoded traversal and length violations. No filesystem access. Percent-encoded text is decoded for the check unless `decodeCheck` is `false`. | `path` |
| `audit_headers` | `headersafe` 1.1.1 | Validate header names and values, audit CSP and Set-Cookie strings, and compare supplied headers with a strict baseline: missing ones in `missingRecommendedHeaders`, present but weak ones (short HSTS `max-age`, `X-Frame-Options` other than `DENY`/`SAMEORIGIN`, permissive cross-origin or referrer policies, ...) in `weakHeaders` as `{ header, value, baseline, reason }`, with the comparison rules in `headerValueRules`. Stronger values are not reported. Missing headers are reported only when `headers` is given. | one of `headers`, `csp`, `setCookie` |
| `audit_redirect` | `redirectcage` 1.0.1 | Evaluate relative or absolute redirect targets against explicit origin, host, protocol, query, fragment and blocked-path policy. | `target` |
| `audit_env` | `envcage` 1.1.1 | Parse dotenv text without expansion or interpolation, optionally validate a schema, and report secret hygiene without returning values. | `dotenv` |
| `audit_cookie` | `cookiecage` 1.1.0 | Parse Cookie headers with duplicate and encoding protection, or serialize a hardened Set-Cookie header. | `mode` plus mode fields |
| `audit_zip_entries` | `zipcage` 1.0.2 | Inspect a small base64 ZIP archive in memory for traversal, polyglot structure, compression bombs, special files, encryption and metadata inconsistencies. | `archiveBase64` |
| `redact_log` | `logcage` 1.0.5 | Sanitize line-forging controls and redact credentials, tokens, sensitive object keys and optional high-precision PII patterns. | exactly one of `text`, `record` |
| `audit_cors` | `corscage` 1.0.2 | Lint a CORS policy and optionally evaluate a bounded request for origin, method, credential, preflight and private-network behavior. | none; `policy` recommended |
| `audit_json` | `jsoncage` 1.0.1 | Inspect JSON text for duplicate keys, prototype-pollution keys, excess depth or size, unsafe numbers, Unicode hazards and NUL hazards. | `json` |
| `lint_security_code` | `sentinel-lint` 0.20.0 | Scan one bounded source snippet for dangerous eval and HTML sinks, Python and Terraform weaknesses, command-injection patterns, hardcoded credential shapes, insecure MCP configuration, supply-chain risks and risky CI, container and Kubernetes patterns. | `code` |

Every tool accepts a JSON object and returns both MCP text content and structured content. Each `tools/list` definition includes an object `outputSchema` for that structured content. Only the boolean `ok` field is required; other fields depend on the tool mode and audit outcome. Package-owned report objects remain extensible. An unsafe audit result normally has `ok: false`; it is not a tool execution failure. `isError: true` is reserved for operational failures inside the tool.

`lint_security_code` also has `ok: false` when it could not scan the snippet. When it could only read a part of it, for example because a quote in a script never closes, `complete` and `summary.complete` are `false`, and `incomplete` and `diagnostics` say why.

## Lifecycle

Clients should send `initialize` first, as the MCP lifecycle expects. The server is intentionally lenient, though: `ping`, `tools/list` and `tools/call` are answered normally before `initialize`, and the answers are the same after it. Every tool is offline and stateless, and `initialize` negotiates nothing the tools depend on, so enforcing the order would add state without protecting anything. Notifications, including `notifications/initialized`, never receive a response. `initialize` itself must be a request with an id.

## Registry metadata

`server.json` describes the package for the Official MCP Registry using schema `2025-12-11`. Its name matches the `mcpName` field in `package.json`, which is how the registry verifies npm package ownership.

`glama.json` declares `draarivpatel-ui` as the GitHub maintainer for Glama ownership claims.

## Development

```sh
npm ci
npm test
npm run test:fuzz
npm run smoke
npm audit
```

The test suite uses only `node:test`. It covers direct behavior for all ten tools, a good and an unsafe call to every tool through a real newline-delimited MCP stdio session, `Content-Length` stdio sessions, malformed JSON, oversized frames, prototype pollution, unknown methods, invalid arguments and repository hygiene.

Runtime dependencies are intentionally limited to the ten security packages. `fast-check` and `ajv` are the only development dependencies, used only by the tests: `fast-check` for the property-based fuzz tests and `ajv` to check results against the output schemas. `fast-check` 5 needs Node.js 22.12 or newer for the fuzz suite; the server itself still runs on Node.js 18.18 or newer and the deterministic suite does not import `fast-check`. The fuzz suite uses seed 20261127 by default, and `FUZZ_SEED` can override it to replay a failure.

## Repository layout

| Path | Purpose |
| --- | --- |
| `bin/cage-mcp-server.mjs` | Executable stdio entrypoint |
| `src/server.mjs` | JSON-RPC validation, hybrid framing, lifecycle and tool dispatch |
| `src/tools.mjs` | Tool schemas, strict input validation and package adapters |
| `src/validation.mjs` | Bounded validation helpers and prototype-key rejection |
| `test/` | Unit, integration, adversarial and hygiene tests |
| `scripts/smoke-mcp.mjs` | Live stdio smoke test used by CI |
| `server.json` | Official MCP Registry publishing metadata |
| `glama.json` | Glama maintainer ownership metadata |

## License

MIT. See [LICENSE](LICENSE).
