# ADA Cloud Audit

> **Alpha** -- This tool is under active development. Check implementations, report
> formats, and CLI options may change without notice.

`ada-cloud-audit` automates security checks from the
[ADA Cloud App and Config Test Guide](https://appdefensealliance.dev/cloud).
It runs against a live cloud account, subscription or project, assesses each
requirement in the Cloud Specification, and writes a JSON results file (and,
for now, DOCX reports).

This release assesses Cloud Specification 2.1.1.

**Use the tagged release, not `develop`.** Install the version tagged
`ada-cloud-audit-v0.2.0`. The `develop` branch changes between releases and its
results may differ from the release you intended to use.

## What the tool covers

Every requirement in the specification appears in the results with a status.
Not every requirement can be checked automatically. The numbers below are what
`ada-cloud-audit --coverage` prints for this release.

| Provider     | Active requirements | Automated | Manual | Retired |
|--------------|--------------------:|----------:|-------:|--------:|
| AWS          | 45                  | 45        | 0      | 5       |
| Azure        | 171                 | 103       | 68     | 10      |
| Google Cloud | 59                  | 54        | 5      | 3       |

One further Google Cloud requirement is parked and not assessed in this release.

- **Automated** -- the tool reads your cloud configuration and reports a verdict.
- **Manual** -- the tool cannot assess this requirement. It appears in the
  results as manual and a person must assess it. In this release this includes
  the Azure Entra ID (identity) requirements that previously used Microsoft Graph,
  and the Azure Key Vault requirements 2.1.1, 2.1.2 and 2.5.1 to 2.5.4; they will
  return after a rewrite. The tool does not use Microsoft Graph, so no Graph
  permissions are needed.
- **Retired** -- the requirement has been retired from the specification. It is
  listed for completeness and is never assessed or marked not applicable.

### Verdicts

Each automated requirement gets one of four verdicts:

- `P` (pass) -- everything the tool needed was read and no problem was found.
- `F` (fail) -- the tool found a problem in the data it could read.
- `NA` (not applicable) -- the requirement does not apply to this environment.
- `INC` (inconclusive) -- the tool could not read something it needed (for
  example, access was denied), and says in the evidence what it could not read.

The tool never reports a pass on data it could not read. If a check could not
read part of what it needs, the result is `INC` naming what was unread, or `F`
if it found a failure in the part it could read.

The `overall` value in the JSON summary is one of:

- `remediation_required` -- at least one requirement failed.
- `incomplete` -- nothing failed, but at least one requirement is inconclusive
  or manual.
- `no_failures_found` -- no failures and nothing left inconclusive or manual.

The tool does not say a system is "in compliance". `no_failures_found` only
means the automated checks found nothing to report.

## Installation

Requires Python 3.12 or later. Install the extra for the provider you assess:

```bash
# AWS (the default provider; no extra needed)
pip install ./cloud-assessment

# Azure
pip install "./cloud-assessment[azure]"

# Google Cloud
pip install "./cloud-assessment[gcp]"

# Development and test dependencies
pip install -e "./cloud-assessment[azure,gcp,dev]"
```

## Configuration and access

The tool only reads. Give it a read-only identity. Where the tool cannot read
something, it reports `INC` for that requirement rather than guessing.

### AWS

The tool uses [boto3 credential resolution](https://boto3.amazonaws.com/v1/documentation/api/latest/guide/credentials.html)
(environment variables, a named profile with `--profile`, or an IAM role).

Attach the AWS-managed policy **`SecurityAudit`** to the identity, and add an
inline policy that allows `account:GetContactInformation`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "account:GetContactInformation", "Resource": "*"}
  ]
}
```

As of policy version v96, `SecurityAudit` covers every call the checks make
except `account:GetContactInformation`, which requirement 2.3.1 reads. Without
the inline policy, 2.3.1 is `INC` naming that action. The calls include
`ec2:DescribeRegions`, which the tool uses to find the regions your account has
enabled, and `sts:GetCallerIdentity`, which needs no permission.

`ReadOnlyAccess` is broader than needed: it also allows reading data such as S3
objects.

**Regions.** The tool assesses every region the account has enabled, except
regions a service control policy blocks. There is no region option.

- A region the account has not enabled is skipped.
- A region, or a requirement in a region, is skipped as blocked by an
  organization policy only when AWS's denial message says a service control
  policy denied the call (the tool recognizes AWS's "explicit deny in a service
  control policy" and "no service control policy allows" messages). The tool
  cannot see the policy itself, so a policy that denies only read actions, or
  that targets the lab's role, produces the same message. For every region shown
  as `blocked_by_org_policy`, get the policy text from the developer and confirm
  that the region holds no in-scope workloads. Each skipped region entry in the
  JSON carries a note saying this.
- A requirement's skip stands only if the whole region is blocked. If the run
  read anything in that region, or got any other kind of error there, the
  requirement is `INC` for that region instead, naming the denied call.
- Any other denial or error in a region gives `INC` for that region.

If `ec2:DescribeRegions` is denied, the tool cannot list the regions and reads
no regional data, so every requirement checked region by region is `INC`, except
that 2.7.8 and 3.11.18 can still be `F` from what they read outside the regions
(S3 bucket policies for 2.7.8, CloudFront distributions for 3.11.18).

`--region` only sets the region the tool starts from (for example where it
makes its first calls); it does not limit which regions are assessed. Settings
that exist per region, such as EBS default encryption and IAM Access Analyzer,
are required in every assessed region.

In the JSON results:

- requirements that are checked region by region carry a `by_region` entry for
  each region;
- account-wide requirements carry a `data_region` entry;
- the metadata records `start_region` and each region's state:
  - `checked` -- at least one requirement read data in the region. A region
    that some requirements could read and others could not is `checked`; each
    requirement's `by_region` entry for the region shows what it could not read.
  - `not_enabled` -- the account has not enabled the region (or every call
    there returned `OptInRequired`).
  - `blocked_by_org_policy` -- every call the tool made in the region was
    denied by a service control policy.
  - `not_read` -- the tool tried the region but read nothing, and not every
    denial came from a service control policy (for example, the lab's role was
    denied there).

### Azure

The tool uses `DefaultAzureCredential` (for example `az login`, environment
variables for a service principal, or a managed identity). Pass the subscription
with `--subscription` or set `AZURE_SUBSCRIPTION_ID`.

Give the identity **Reader** on the subscription. The tool reads only the
management plane; it does not read Key Vault keys or secrets.

No Microsoft Graph permissions are needed. Requirements that depend on Entra ID
are manual in this release.

### Google Cloud

The tool uses [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials):

```bash
# Interactive login (development)
gcloud auth application-default login

# Service account key (CI / automation)
export GOOGLE_APPLICATION_CREDENTIALS="/path/to/key.json"
```

Pass the project with `--project`. Grant these roles on the project:

- **Viewer** (`roles/viewer`)
- **Security Reviewer** (`roles/iam.securityReviewer`)
- **Cloud Asset Viewer** (`roles/cloudasset.viewer`)
- **Essential Contacts Viewer** (`roles/essentialcontacts.viewer`)

The checks call these Google Cloud APIs, so enable them in the project: Compute
Engine, Cloud Storage, Cloud Resource Manager, Identity and Access Management
(IAM), Cloud Key Management Service (KMS), Cloud Logging, Cloud Monitoring, Cloud
Functions, Cloud SQL Admin, BigQuery, Cloud DNS, Cloud Asset, and Essential
Contacts. If an API is not enabled the calls fail and the affected requirements
are reported `INC`.

## Usage

```bash
# AWS (the default provider)
ada-cloud-audit --output-dir ./results

# A specific AWS profile
ada-cloud-audit --profile my-profile --output-dir ./results

# Azure
ada-cloud-audit --provider azure --subscription <subscription-id> --output-dir ./results

# Google Cloud
ada-cloud-audit --provider gcp --project my-gcp-project --output-dir ./results

# JSON output only (skip DOCX report generation)
ada-cloud-audit --provider gcp --project my-gcp-project --json-only

# Print the coverage table and exit (no cloud access needed)
ada-cloud-audit --coverage

# Verbose output (prints each check result to the console)
ada-cloud-audit --verbose --output-dir ./results
```

### Report metadata

These optional flags populate the header fields in the reports:

```bash
ada-cloud-audit \
  --lab-name "Example Security Lab" \
  --app-name "My Application" \
  --app-version "2.1.0" \
  --company "Example Corp" \
  --output-dir ./results
```

### All options

```
usage: ada-cloud-audit [-h] [--provider {aws,azure,gcp}] [--profile PROFILE]
                       [--project PROJECT] [--subscription SUBSCRIPTION]
                       [--region REGION] [--output-dir OUTPUT_DIR]
                       [--lab-name LAB_NAME] [--app-name APP_NAME]
                       [--app-version APP_VERSION] [--company COMPANY]
                       [--json-only] [--coverage] [--verbose]
```

## Output

Each run produces:

- `assessment_results.json` -- machine-readable results for every requirement
- `Cloud App and Config Compliance Report.docx` -- formatted compliance report
  (unless `--json-only` is used)
- `Cloud App and Config Developer Test Report.docx` -- developer-facing test
  report (unless `--json-only` is used)

DOCX generation requires the report templates in
`Submission Forms and Templates/Lab Templates/`.

DOCX reports are deprecated and will be removed in a later release.
`assessment_results.json` is the tool's complete record of a run.

The run stops without writing results if the packaged requirement list cannot
be loaded or checked.

## Running tests

```bash
pip install -e "./cloud-assessment[azure,gcp,dev]"
pytest cloud-assessment/tests/ -v
```
