# Changelog

All notable changes to the ASA-WG standards will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.3.0] - 2026-12-09

### Added — AI Agent Profile
- Initial **AI Agent** profile: `AI Profile/AI Agent Specification.md` and `AI Profile/AI Agent Test Guide.md` — security requirements and assessment methodology for AI Agents across six domains (Model & Data Integrity, Agent Governance, Input/Output Security, Infrastructure & Resource Management, Privacy & User Trust, AI Tool Interface). An Agent is certified at AL2 together with the released underlying profile for its deployment architecture: MASA (mobile), DASA (desktop), or CASA (web).
- `AI Profile/AI Agent-Tool Interface Contract.md` — Agent–Tool interface obligations: C1 identity propagation, C2 data/control separation, C3 consent for consequential actions, and C4 sensitive-action idempotency and outcome reconciliation. Certified Agents MUST satisfy the applicable mandatory Agent-side obligations.
- Requirements include fresh per-action consent for independently classified Sensitive Actions, bound to the initiating user and approved parameters; user-scoped, audience-bound credentials for public remote MCP; Agent-controlled requester attribution and separation of Tool content from trusted UI, including supported MCP form/URL elicitation with explicit URL-navigation consent and no automatic prefetch; declared authorized private-data use and persistence; and conditional stable action IDs with safe uncertain-outcome handling.
- Assessment protocol: Agents are assessed against the ADA Malicious Reference Tool (MRT) as untrusted input; ten independent executions per stochastic case unless applicable source guidance differs; eight qualified red-team hours for initial/full review; quarterly automated maintenance and material/major-change review; and per-verification applicability and evidence records.
- Machine-readable assessment assets referenced by the Test Guide: `assessment/ai/AI Agent Assessment Applicability.json` (inventory of the 37 Agent audit IDs), `assessment/ai/AI Agent Assessment Plan.schema.json`, synthetic worked examples in `scripts/tests/fixtures/ai/AI Agent Assessment Examples.json`, and the policy provenance record `scripts/data/ai/AI Agent Policy Alignment.json`.

### Changed
- `README.md` now lists the DASA and AI Agent profiles.

### Notes
- Underlying-profile references remain pinned to the released MASA/CASA 2.1.1 and DASA 2.2.0 specifications and test guides. This release does not change MASA, CASA, DASA, or Cloud App & Config, so their documents and Lab Templates keep their existing version stamps.
- Not included in this release: AI Tool Specification, AI Tool Testing Guide, AI Tool Local Android Requirements, AI Tool Minimum Security Register, and the optional Agent–Tool Identity and Consent Wire Format (D1). D1 is not required for AI Agent certification. Links from the released documents to the Local Android Requirements and Minimum Security Register refer to material that is not part of this release.
- The WG issues and PRs included in this release are listed in the Release v2.3.0 pull request.

## [2.2.0] - 2026-06-11

### Added
- Initial **Desktop Application Security Assessment (DASA)** profile: `DASA/DASA Specification.md` and `DASA/DASA Test Guide.md` — a baseline security profile for Windows, macOS, and Linux desktop applications, adapted from AFINE DASVS v1.0.0, NIAP PP_APP v2.0, and the OWASP Desktop App Security Top 10. This is the initial version of the profile; additional domains are tracked for future iterations (see Coverage Notes). Includes the DASA submission artifacts: developer onboarding questionnaires (AL0 & AL1, AL2) and lab report templates (Compliance Report, Developer Test Report). (#306, #350)

## [2.1.1] - 2026-06-03

### Changed
- Removed embedded Revision History tables from MASA, CASA, and Cloud App & Config spec documents; version history is now tracked via GitHub Releases and CHANGELOG.md (#341)
- Added a "Document versioning" convention to `CONTRIBUTING.md`: the canonical change history is GitHub Releases + `CHANGELOG.md`, and each spec carries a single top-of-file version stamp updated on the release branch
- Updated the "Specification Version" box in all Lab Templates to `v2.1.1` so the report templates stay in sync with the released specs, and documented this as a required Stage 3 release step in `CONTRIBUTING.md` (#330)
- Added an "Engagement team members" row to the front-page table of all Lab Templates (Compliance Report and Developer Test Report), so the CB can verify the personnel who performed the assessment hold the qualifications required by the ADA scope (#206)

## [2.1.0] - 2026-05-06

### Added — Cloud App & Configuration Profile
- 76 new Azure CIS Level 1 checks from Azure Foundations v5.0.0, Compute v2.0.0, and Database v2.0.0 benchmarks
- New Azure services: Databricks, Batch, Container Instances, Redis, Cosmos DB, Data Factory, App Service Environment, Virtual Machines
- 21 Entra ID checks implemented via Microsoft Graph API (previously INCONCLUSIVE stubs)
- 2 new AWS monitoring checks for full CIS L1 coverage: security group changes (CIS 5.10), NACL changes (CIS 5.11)
- 8 new GCP checks for full CIS L1 coverage: Shielded VM, no public IP, App Engine HTTPS, OS updates, Bucket Lock retention, uniform bucket access, PostgreSQL log_error_verbosity and log_statement flags
- Coverage Notes section documenting Azure CIS L1 gaps planned for future release
- DOCX report templates updated with all new requirements (282 entries)
- 21 new DOCX report generation tests

### Changed — Cloud App & Configuration Profile
- Updated CIS benchmark references: AWS v2.0.0 → v7.0.0, GCP v2.0.0 → v4.0.0, Azure Foundations → v5.0.0, Azure Compute → v2.0.0, Azure Database → v2.0.0
- Fixed Azure registry spec ID renumbering (~40 checks aligned to specification)
- Fixed DOMAINS dict: domain 5 "Data Protection" → "Storage"
- Standardized all REMOVED entries to consistent stub format
- Fixed 21 broken TOC links, duplicate TOC entries, and copy-paste artifacts in Test Guide
- Fixed GCP 6.6.3 CIS reference (was 6.3.7, corrected to 6.3.3)
- Python requirement updated to >=3.12

### Removed — Cloud App & Configuration Profile
- Marked 18 requirements as REMOVED (retired or reclassified to L2 in updated CIS benchmarks)

## [2.0.0] April 3, 2026

### Changed
- Rebranding Mobile App Profile from ASA to MASA v2 (#212)
- Rebranding Web App Profile from ASA to CASA v2 (#213)
- Updated submission form processes
- Added issue and PR templates for standards management workflow

### Added
- `CONTRIBUTING.md` — Standards management lifecycle documentation
- `CHANGELOG.md` — Version history tracking
- `LICENSE` — CC BY-SA 4.0 licensing terms
- GitHub Issue template for new requirements
- GitHub Pull Request template

## [1.0] - 2024-10-11

### Added
- Initial release of ASA-WG standards
- Mobile App Security Assessment (MASA) Profile v1.0
- Web App Security Assessment (CASA) Profile v1.0
- Cloud App & Configuration Profile v1.0
