# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately using GitHub Private Vulnerability Reporting on this repository rather than opening a public issue. Include a clear description of the issue, affected version or commit, and minimal reproduction steps.

## Deployment Model

`otelier` is designed to run as a local sidecar bound to `127.0.0.1:4318`.

- When binding to a non-loopback address (`--host 0.0.0.0` or similar), configure bearer authentication with `--auth-token` or `OTELIER_AUTH_TOKEN`.
- Cross-origin browser access is disabled by default; enable it only for trusted origins via `--cors-origin`.
- Pass upstream credentials via `OTELIER_FORWARD_HEADER` (or `--config` with restricted file permissions); `OTELIER_*` environment variables are stripped from supervised child processes.
- Enable `--scrub-secrets` to redact matched credentials from incoming OTLP JSON and Protobuf payloads prior to local disk persistence and upstream forwarding.
