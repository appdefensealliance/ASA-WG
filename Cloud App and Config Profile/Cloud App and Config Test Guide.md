# App Defense Alliance Cloud App and Config Profile — Test Guides

> **Note:** The Cloud App and Config Test Guide has been split into **per-provider Test Guides** so each cloud platform can be reviewed, maintained, and assessed independently. The canonical requirement list remains in [`Cloud App and Config Specification.md`](Cloud%20App%20and%20Config%20Specification.md), and version history is maintained via [GitHub Releases](https://github.com/appdefensealliance/ASA-WG/releases) and [`CHANGELOG.md`](../CHANGELOG.md).

## Provider Test Guides

| Platform | Test Guide | CIS Benchmark Baseline | Active Requirements |
| --- | --- | --- | ---: |
| **Alibaba Cloud** | [Alibaba Cloud Test Guide](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md) | CIS Alibaba Cloud Foundation Benchmark v2.0.1 | 50 |
| **AWS** | [AWS Test Guide](Test%20Guides/AWS%20Test%20Guide.md) | CIS Amazon Web Services Foundations Benchmark v7.0.0 | 45 |
| **Azure** | [Azure Test Guide](Test%20Guides/Azure%20Test%20Guide.md) | CIS Microsoft Azure Foundations v5.0.0, Compute Services v2.0.0, Database Services v2.0.0 | 171 |
| **Google** | [Google Cloud Test Guide](Test%20Guides/Google%20Cloud%20Test%20Guide.md) | CIS Google Cloud Platform Foundation Benchmark v4.0.0 | 59 |
| **IBM Cloud** | [IBM Cloud Test Guide](Test%20Guides/IBM%20Cloud%20Test%20Guide.md) | CIS IBM Cloud Foundations Benchmark v2.0.0 | 50 |
| **OCI** | [OCI Test Guide](Test%20Guides/OCI%20Test%20Guide.md) | CIS Oracle Cloud Infrastructure Foundations Benchmark v3.1.2 | 45 |
| **Snowflake** | [Snowflake Test Guide](Test%20Guides/Snowflake%20Test%20Guide.md) | CIS Snowflake Foundations Benchmark v2.0.1 | 31 |
| **Tencent Cloud** | [Tencent Cloud Test Guide](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md) | CIS Tencent Cloud Foundation Benchmark v1.0.1 | 40 |

## Overview

Each provider Test Guide contains the rationale, external CIS references, required evidence, audit procedures, and verification criteria for every requirement assigned to that platform in [`Cloud App and Config Specification.md`](Cloud%20App%20and%20Config%20Specification.md).

## Applicability

This profile is intended for system and application administrators, security specialists, auditors, help desk, platform deployment, and/or DevOps personnel who plan to develop, deploy, assess, or secure solutions in the cloud. Assessors and developers use the Test Guide(s) corresponding to the cloud platform(s) in scope for the application.

## Supporting Documents

- [Cloud App and Config Specification](Cloud%20App%20and%20Config%20Specification.md) — cross-provider requirement definitions and domain mapping
- [Cloud Profile and Config Audit Summary](Cloud%20Profile%20and%20Config%20Audit%20Summary.md) — per-platform summary of audit requirements
