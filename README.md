# ssrfguard

[![npm version](https://img.shields.io/npm/v/@farryq/ssrfguard.svg)](https://www.npmjs.com/package/@farryq/ssrfguard)
[![CI](https://github.com/farryq/ssrfguard/actions/workflows/ci.yml/badge.svg)](https://github.com/farryq/ssrfguard/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency local **SSRF (Server-Side Request Forgery) Static Auditor** — catches user-controlled `fetch`/`axios`/`requests` URLs, cloud metadata (`169.254.169.254`) access, `file://`/`gopher://` schemes, unvalidated redirect following, and dynamic host injection with SARIF 2.1.0, Baseline PR Diffing, `--staged`, and `action.yml`.

```bash
npx @farryq/ssrfguard --demo
npx @farryq/ssrfguard src/ --sarif --output ssrfguard.sarif
```

## License
MIT
