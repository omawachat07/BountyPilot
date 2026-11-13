# BountyPilot — Third-Party Licenses & Open-Source Attributions

BountyPilot integrates with and adapts interfaces from several open-source security tools and libraries. This document provides formal attribution, licensing notices, and copyright statements in full compliance with their respective licenses.

---

## 1. Optional External Security CLI Adapters

BountyPilot uses a decoupled adapter architecture: external security CLI tools are optional executable binaries discovered on the system PATH or via environment variables. Upstream source code is **not** vendored or compiled directly into BountyPilot.

### ProjectDiscovery Tools

#### ProjectDiscovery Nuclei
- **Project:** `projectdiscovery/nuclei`
- **Upstream Repository:** https://github.com/projectdiscovery/nuclei
- **Supported Versions:** `v3.0.0` - `v3.3.x`
- **License:** **MIT License**
- **Copyright:** (c) 2020-2024 ProjectDiscovery, Inc.
- **License Terms:**
```
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
```

#### ProjectDiscovery Subfinder
- **Project:** `projectdiscovery/subfinder`
- **Upstream Repository:** https://github.com/projectdiscovery/subfinder
- **Supported Versions:** `v2.6.0` - `v2.7.x`
- **License:** **MIT License**
- **Copyright:** (c) 2020-2024 ProjectDiscovery, Inc.

#### ProjectDiscovery Dnsx
- **Project:** `projectdiscovery/dnsx`
- **Upstream Repository:** https://github.com/projectdiscovery/dnsx
- **Supported Versions:** `v1.1.0` - `v1.2.x`
- **License:** **MIT License**
- **Copyright:** (c) 2020-2024 ProjectDiscovery, Inc.

#### ProjectDiscovery Httpx (CLI)
- **Project:** `projectdiscovery/httpx`
- **Upstream Repository:** https://github.com/projectdiscovery/httpx
- **Supported Versions:** `v1.3.0` - `v1.6.x`
- **License:** **MIT License**
- **Copyright:** (c) 2020-2024 ProjectDiscovery, Inc.

#### ProjectDiscovery Naabu
- **Project:** `projectdiscovery/naabu`
- **Upstream Repository:** https://github.com/projectdiscovery/naabu
- **Supported Versions:** `v2.1.0` - `v2.3.x`
- **License:** **MIT License**
- **Copyright:** (c) 2020-2024 ProjectDiscovery, Inc.

### OWASP Tools

#### OWASP ZAP (Zed Attack Proxy)
- **Project:** `zaproxy/zaproxy`
- **Upstream Repository:** https://github.com/zaproxy/zaproxy
- **Supported Versions:** `v2.12.0` - `v2.15.x`
- **License:** **Apache License 2.0**
- **Copyright:** (c) 2010-2024 OWASP Zed Attack Proxy Project
- **License Terms:**
```
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
```

---

## 2. Core Python Dependencies

| Package | Version Range | License | Project URL |
|---|---|---|---|
| `fastapi` | `>=0.110.0` | MIT | https://github.com/fastapi/fastapi |
| `uvicorn` | `>=0.29.0` | BSD-3-Clause | https://github.com/encode/uvicorn |
| `pydantic` | `>=2.6.0` | MIT | https://github.com/pydantic/pydantic |
| `httpx` | `>=0.27.0` | BSD-3-Clause | https://github.com/encode/httpx |
| `dnspython` | `>=2.6.0` | ISC License | https://github.com/rthalley/dnspython |
| `cryptography` | `>=42.0.0` | Apache-2.0 / BSD | https://github.com/pyca/cryptography |
| `beautifulsoup4` | `>=4.12.0` | MIT | https://launchpad.net/beautifulsoup |
| `reportlab` | `>=4.1.0` | BSD | https://www.reportlab.com/ |
| `jinja2` | `>=3.1.0` | BSD-3-Clause | https://github.com/pallets/jinja |
| `pytest` | `>=8.0.0` | MIT | https://github.com/pytest-dev/pytest |

---

## 3. Frontend Web Dependencies

| Package | Version | License | Project URL |
|---|---|---|---|
| `react` | `^18.3.1` | MIT | https://github.com/facebook/react |
| `react-dom` | `^18.3.1` | MIT | https://github.com/facebook/react |
| `vite` | `^5.4.2` | MIT | https://github.com/vitejs/vite |
| `tailwindcss` | `^3.4.1` | MIT | https://github.com/tailwindlabs/tailwindcss |
| `lucide-react` | `^0.344.0` | ISC | https://github.com/lucide-icons/lucide |

---

## 4. Notice & Non-Endorsement

1. **Independent Project:** BountyPilot is an independent open-source project and is neither affiliated with, endorsed by, nor sponsored by ProjectDiscovery, Inc. or the OWASP Foundation.
2. **Defensive Invariant:** All adapters enforce ScopeGuard boundary checks, rate limiting, and non-destructive configurations by default.
