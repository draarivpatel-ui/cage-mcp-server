# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

### Added

- `audit_headers` reports present but weak non-CSP baseline headers in `weakHeaders` (`{ header, value, baseline, reason }`) and documents the comparison rules in `headerValueRules`; stronger or equivalent values are not reported (#2).

### Changed

- `audit_path` checks percent-encoded paths by default. Pass `decodeCheck: false` for the old behaviour.
- `audit_headers` reports missing headers only when `headers` is given, so a policy or cookie can be checked on its own. It checks a cookie from both `headers` and `setCookie`, and reports a header given twice.

### Fixed

- `lint_security_code` reports `ok: false` when the snippet was not scanned, for example because it is larger than `maxFileSize`.
- `lint_security_code` applies the GitHub Actions rules to any `.yml` or `.yaml` snippet, not only `action.yml`.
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
