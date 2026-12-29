# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

### Security

- `lint_security_code` uses `sentinel-lint` 0.20.0, with 97 rules instead of 55. It can report findings in snippets that were clean before, for example Terraform, GitLab CI, mutable container images, Python supply-chain and deserialization weaknesses, and more Kubernetes hardening faults.

### Added

- `cage-mcp-server --version` and `--help` print the version and a short help. Before, both waited for a client without a word.
- `lint_security_code` accepts a bounded portable relative path in `filename`, such as `k8s/deployment.yaml` or `.circleci/config.yml`, so the path-aware scanner rules can run. Bare YAML names keep their earlier meaning and are scanned as GitHub workflow files, except `.gitlab-ci.yml`, which gets the GitLab CI rules now.
- `lint_security_code` returns `complete` and `incomplete` beside `summary.complete` and `diagnostics` when only part of a snippet could be read.

### Changed

- The backing packages are `pathcage` 1.2.0, `headersafe` 1.1.1, `redirectcage` 1.0.1, `envcage` 1.1.1, `cookiecage` 1.1.0, `zipcage` 1.0.2, `logcage` 1.0.5, `corscage` 1.0.2, `jsoncage` 1.0.1 and `sentinel-lint` 0.20.0.
- `audit_env` uses the stricter secret validation of `envcage` 1.1.1. An obvious placeholder followed only by digits, a long value made by repeating shorter text, or a long counting digit sequence can now be refused.
- The tests use `ajv` 8.21.0 and `fast-check` 5.0.1. The fuzz suite needs Node.js 22.12 or newer; the server itself needs Node.js 18.18 or newer, as `sentinel-lint` does.

## [1.1.2] - 2026-12-24

### Security

- `redact_log` uses `logcage` 1.0.4. A Telegram bot token inside the address of its API stayed readable, for example `https://api.telegram.org/bot123456789:AA.../sendMessage`. Look again at logs that hold such an address, and replace the token.

### Changed

- Every release also updates the entry in the MCP Registry, which still showed 1.0.0.

## [1.1.1] - 2026-12-24

### Security

- `redact_log` uses `logcage` 1.0.3. 1.1.0 could leave a secret readable in some more forms, for example `Authorization: Token "..."`, a `Bearer` token that holds `|`, `"password"=>"..."`, names such as `DB_PASSWORD=...`, percent-encoded text, and GitLab, DigitalOcean and Telegram tokens. The [logcage changelog](https://github.com/draarivpatel-ui/logcage/blob/main/CHANGELOG.md) has the full list. Look again at logs that hold one of these, and replace the secret.

### Changed

- `lint_security_code` uses `sentinel-lint` 0.6.0, with 55 rules instead of 32. It can report findings in files that were clean before, for example a workflow that prints text from a pull request into a shell.
- When only a part of the snippet could be read, `summary.complete` is `false` and `diagnostics` says why.

## [1.1.0] - 2026-12-24

### Security

- `redact_log` could leave a secret, or the first part of one, readable in its result when it was given `text`. It shortened and escaped the text before it looked for secrets. It now looks for secrets first and shortens last. Everybody who uses `redact_log` with `text` should upgrade. Look again at logs that were cleaned with 1.0.0 before you share them, and replace any secret that is still readable in one.
- `redact_log` now uses `logcage` 1.0.2. In `text` and in `record`, terminal colour codes, invisible characters and line breaks written as `\n` no longer hide a secret. It also masks `Digest` and other schemes in `Authorization` and `Proxy-Authorization` headers, very long tokens, cookie headers inside JSON text, list items named in `redactPaths`, and email and IPv4 addresses at the end of a sentence.
- `redact_log` no longer keeps the server busy for a long time on some long texts.

### Added

- Every tool describes its result in an `outputSchema` (#1, #18). Thanks to [@atirupati7](https://github.com/atirupati7).
- `audit_headers` reports present but weak non-CSP baseline headers in `weakHeaders` (`{ header, value, baseline, reason }`) and documents the comparison rules in `headerValueRules`; stronger or equivalent values are not reported (#2).
- `lint_security_code` uses `sentinel-lint` 0.5.0, with new rules for Dockerfiles, Compose files, agent instruction files, GitHub Actions and MCP config files. A finding can carry `related` places.

### Changed

These change answers you may rely on:

- `audit_path` checks percent-encoded paths by default. Pass `decodeCheck: false` for the old behaviour.
- `audit_headers` reports missing headers only when `headers` is given, so a policy or cookie can be checked on its own. It checks a cookie from both `headers` and `setCookie`, and reports a header given twice.
- `lint_security_code` can report findings in files that were clean before, for example a workflow job without `permissions`.
- All ten security packages moved to their newest versions, and most tools are stricter:
  - `audit_path` (`pathcage` 1.1.0) refuses more reserved Windows names, such as `con.txt.bak`, one more invisible direction character, and text that is still encoded after the last decoding step.
  - `audit_headers` (`headersafe` 1.1.0) reads a policy more like a browser does: names in any letter case, the first of two equal directives, and inline event handlers. Two policies joined by a comma must be checked one at a time. It accepts a cookie value in double quotes. Where a browser is less strict, so is the audit: an empty directive means `'none'`, a broad source next to `'strict-dynamic'` is a warning, and `Secure` and `HttpOnly` count also with a value.
  - `audit_redirect` (`redirectcage` 1.0.1) blocks a path in `blockedPaths` also when the entry is written percent-encoded.
  - `audit_cookie` (`cookiecage` 1.0.1) refuses a domain that ends in a number.
  - `audit_zip_entries` (`zipcage` 1.0.1) finds more reserved names, more names that are equal on some systems, and more unclear archive endings.
  - `audit_cors` (`corscage` 1.0.1) refuses a malformed IPv6 origin and reports localhost wildcards that need `allowHttpLocalhost`.
  - `audit_env` (`envcage` 1.0.1) refuses more placeholder values for a `secret`, such as `your_api_key_here`.
  - `audit_json` (`jsoncage` 1.0.1) gave the same answers as before in our comparison.

### Fixed

- `lint_security_code` reports `ok: false` when the snippet was not scanned, for example because it is larger than `maxFileSize`. That result has no `scannedFilename`.
- `lint_security_code` applies the GitHub Actions rules to any `.yml` or `.yaml` snippet, not only `action.yml`.
- A `Content-Length` message gives the same result however the client splits its writes, and the 8 KiB header limit holds for every header (#19). Thanks to [@atirupati7](https://github.com/atirupati7).
- Names such as `toString` are refused as unknown tools.
- A refused request is answered with its own `id` instead of `null`.
- `audit_path` refuses a root that is not absolute on the system the server runs on.

## [1.0.0] - 2026-11-27

### Added

- Initial public MCP stdio server with JSON-RPC 2.0 initialization, ping, tool discovery and tool invocation.
- Hybrid newline-delimited and strict `Content-Length` framing with bounded message sizes and malformed-input recovery.
- Ten AppSec tools backed by `sentinel-lint`, `pathcage`, `headersafe`, `redirectcage`, `envcage`, `cookiecage`, `zipcage`, `logcage`, `corscage` and `jsoncage`.
- Prototype-pollution rejection before JSON-RPC object use.
- Secret-minimizing output for dotenv and cookie audits.
- End-to-end stdio tests, adversarial framing tests, tool tests and repository hygiene tests.
- Ubuntu and Windows CI across Node.js 18, 20, 22 and 24.
- Official MCP Registry metadata in `server.json` and npm ownership metadata in `package.json`.
- Glama maintainer metadata in `glama.json`.
