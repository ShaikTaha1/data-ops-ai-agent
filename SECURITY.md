# Security Policy

## Reporting a Vulnerability

If you discover a prompt-injection bypass, path traversal, or secret-redaction gap, report it via a private GitHub Security Advisory or [LinkedIn](https://www.linkedin.com/in/shaiktaha).

## Safety Defaults

- Mutating tools remain `BLOCKED_PENDING_APPROVAL` unless an explicit human approval callback returns `True`.
- Never commit `.env` or real API keys; use `.env.example` as a template only.
