# Security Policy

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| 2.1.x   | :white_check_mark: |
| < 2.1   | :x:                |

## Reporting a Vulnerability

Please report security vulnerabilities **privately** through either channel:

- **GitHub Security Advisories** (preferred — private disclosure, spam-filtered, structured workflow):
  https://github.com/niteshghimire0147/web-vuln-scanner/security/advisories/new
- **Email:** niteshghimire0147@gmail.com (for those without a GitHub account)

**Do NOT open a public GitHub issue for security vulnerabilities.**

Please include:

- A description of the vulnerability
- Steps to reproduce
- Potential impact
- A suggested fix, if you have one

### Response timeline

- **Acknowledgement:** within 48 hours
- **Initial assessment:** within 7 days
- **Fix / patch:** within 30 days for critical issues; lower severities in the next release cycle

### Scope

In scope:

- The scanner itself (`main.py`, `modules/`, `core/`, `agentic/`, `reporter/`, `ingest/`, `automation/`)
- Its subprocess invocation and dependency handling
- CI/CD configuration

Out of scope:

- Target applications the scanner is pointed at (finding those is the tool's purpose)
- Denial of service through extreme inputs
- Third-party dependencies (please report those upstream)
- Issues already disclosed publicly

## Safe harbour

We consider security research conducted in good faith to be authorised. We will not pursue legal
action against researchers who follow this policy, avoid privacy violations and service disruption,
and give us reasonable time to address an issue before public disclosure.

## Disclosure

Once a fix is released, the advisory is published. Reporters are credited unless they ask to remain
anonymous.

## Responsible use

This tool is for **authorised security testing only**. Using it against systems without explicit
written permission is illegal. See [DISCLAIMER.md](DISCLAIMER.md).
