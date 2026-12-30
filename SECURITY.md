# Security Policy

## Supported versions

Security fixes are provided for the latest revision on the default branch.
Older revisions are not maintained; users should upgrade to the latest commit.

## Reporting a vulnerability

Please do not disclose suspected vulnerabilities in public issues.

Use GitHub's **Report a vulnerability** feature on this repository's
Security tab to submit a private report. Include:

- A concise description and the affected version or commit.
- Reproduction steps and the impact you believe is possible.
- Any suggested mitigation, if known.

The maintainers will acknowledge reports as soon as practical and coordinate
a fix and disclosure timeline with the reporter. Please allow reasonable time
for investigation before public disclosure.

## Safe operation

- Run the dashboard server only on trusted local machines. It binds to
  `127.0.0.1` and is not designed for exposure to an untrusted network.
- Keep API keys out of source control and restrict access to the local
  configuration directory.
- Only monitor assets and accounts you own or are authorized to assess.
