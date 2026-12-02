# Open-source EASM landscape

This is a representative survey of maintained open-source components and public references relevant to Galeon, not a claim that every tool or data source has been enumerated. Tool capabilities, maintainership, licenses, and upstream terms change; re-check each before adoption or redistribution. Public GitHub descriptions and repository license badges are discovery signals, not a substitute for reviewing the actual license and dependencies.

## Coverage map

| Area | Projects / source | Strengths | Gaps and Galeon fit |
|---|---|---|---|
| Attack-surface mapping | [OWASP Amass](https://github.com/owasp-amass/amass) | Broad network mapping and asset discovery, passive OSINT sources, asset database/model. | A powerful discovery engine, not a multi-tenant MSP workflow or authorization system. Assess individual data sources, API keys, operational modes, and license before integrating. |
| Passive subdomain enumeration | [ProjectDiscovery Subfinder](https://github.com/projectdiscovery/subfinder) | Focused passive subdomain collection from configured sources. | Coverage depends on source availability and credentials; results need provenance, ownership checks, freshness, and deduplication. |
| Modular OSINT | [SpiderFoot](https://github.com/smicallef/spiderfoot) | Many OSINT modules and correlation approaches across public sources. | Module behavior varies; carefully review each module for external requests, data disclosure, and active behavior. Do not enable all modules indiscriminately. |
| DNS, HTTP, TLS metadata | [dnsx](https://github.com/projectdiscovery/dnsx), [httpx](https://github.com/projectdiscovery/httpx), [tlsx](https://github.com/projectdiscovery/tlsx) | Reusable DNS querying, HTTP probing, and TLS data collection primitives. | These are active network tools in common use. Galeon should wrap any integration with verified scope, customer-approved windows/exclusions, public-address enforcement, conservative rates, no redirect following, and audit evidence. |
| Template-based vulnerability detection | [Nuclei](https://github.com/projectdiscovery/nuclei) | Large customizable template ecosystem across web, network, DNS, and cloud cases. | Its broad template behavior is outside Galeon’s initial low-impact profile. Do not enable arbitrary templates or treat template output as verified findings; revisit only with a separately approved product scope and strict template review. |
| Cloud inventory graph | [Cartography](https://github.com/cartography-cncf/cartography) | Ingests infrastructure assets and relationships into a graph. | Adds valuable customer-authorized cloud context but is not external passive discovery; cloud credentials and graph tenancy require careful design. |
| Cloud security posture | [Prowler](https://github.com/prowler-cloud/prowler) | Multi-cloud security and compliance checks. | Complements EASM with customer-authorized posture findings; keep these distinct from externally observed attack-surface evidence. Use least-privilege read-only roles. |
| Authorized repository secret signals | [Gitleaks](https://github.com/gitleaks/gitleaks), [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Detect secret-like material in authorized repositories; TruffleHog also advertises verification capabilities. | Restrict to customer-connected repositories, redact values, and never validate credentials against live services. Gitleaks reports MIT; TruffleHog reports AGPL-3.0, which needs commercial integration review. |
| Public certificate intelligence | [crt.sh](https://crt.sh/) | Public certificate-transparency search useful for candidate hostnames. | A data service, not an EASM platform; no Galeon-controlled SLA. Querying discloses the customer’s root domain to the service, so Galeon requires explicit customer approval. |
| Assessment methodology | [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) | Planning, conducting, analyzing, and reporting technical assessments. | A process reference, not authorization. Galeon’s workflow still requires per-customer written permission, rules of engagement, exclusions, approved windows, contacts/escalation path, and a documented stop procedure. |

## Integration strategy

1. Keep a Galeon-owned normalized asset, observation, and finding model. Each item needs tenant, source, timestamp, evidence, confidence, and lifecycle state.
2. Prefer narrow, reviewed adapters over shelling out to whole recon frameworks. Record each source’s active/passive behavior, license, API terms, data processing, rate policy, and required credentials.
3. Separate passive collection, low-impact verification, cloud posture, and repository signals in both policy and reporting. A candidate from OSINT is not automatically an authorized or confirmed asset.
4. Require customer authorization and an explicit third-party disclosure choice before querying public services. Require a verified domain, approved time window, exclusions, service-wide kill switch, and bounded request policy before active checks.
5. Treat open-source components as coverage building blocks, not as evidence of parity with commercial EASM services. Commercial coverage can depend on proprietary telemetry, attribution, continuously maintained sources, and operational support.

## Current Galeon prototype coverage

Implemented: tenant API keys, tenant-scoped domain scopes, authorization attestation plus DNS TXT control verification, opt-in `crt.sh` discovery, excluded subdomains, and policy-gated DNS/TLS/HTTP `HEAD` metadata checks.

Not implemented yet: IP/CIDR scopes, cloud and repository connectors, broad OSINT module integrations, SSO/RBAC, a web UI, durable cancellable job queues, production database/deployment, and full incident/escalation workflows. The prototype does not run vulnerability templates or exploit checks.
