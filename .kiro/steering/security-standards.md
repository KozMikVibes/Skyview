# Security Standards Steering

## Security Priority
This is a security operations application. Security is a first-class requirement.

## Secrets Management
- Never hardcode API keys, tokens, or credentials.
- Load secrets from environment variables or approved secret stores.
- Do not log secrets.
- Do not display secrets in the UI.
- Example secrets include:
  - OpenCTI token
  - XSOAR API key

## Transport and Network
- Verify TLS certificates by default.
- Make TLS verification opt-out only for controlled dev scenarios.
- Use request timeouts for all outbound API calls.
- Use retry logic with bounded attempts and backoff.

## Input and Output Handling
- Validate external API response structure before consuming fields.
- Do not trust remote response shape blindly.
- Sanitize or safely render strings from external systems.
- Treat all external data as untrusted.

## Access Model
- Prefer read-only service accounts for MVP integrations.
- Avoid write-back features in the MVP unless explicitly scoped.
- Keep high-risk response actions outside the dashboard until formally designed.

## Logging
- Log operational failures without leaking secrets or sensitive payloads.
- Avoid full raw dumps of indicator or incident records unless redacted.

## Safe Defaults
- Empty state is safer than fabricated data.
- Mock data usage must be explicit and environment-controlled.
- Sensitive pages should be designed for future authentication and authorization.

## Dependency Discipline
- Keep dependencies minimal.
- Avoid adding packages without a clear need.
- Prefer mature, maintained libraries.