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
Contacts. The tool reads the project through Cloud Resource Manager before any
check runs, so if that API is not enabled the run stops without writing results.
If another API is not enabled its calls fail and the affected requirements are
reported `INC`.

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
                       [--json-only] [--coverage] [--signing-key PATH]
                       [--verbose]
```

`--signing-key` is described under [Signing results](#signing-results). Two
subcommands have their own options:

- `ada-cloud-audit keygen --out-dir DIR [--name NAME]` creates a signing key
  pair.
- `ada-cloud-audit verify PATH... --trusted-keys FILE [--scope FILE]
  [--out-dir DIR]` checks results files and combines them. Run either with
  `-h` for details.

## Output

Each run produces:

- `assessment_results.json` -- machine-readable results for every requirement
- `Cloud App and Config Compliance Report.docx` -- formatted compliance report
  (unless `--json-only` is used)
- `Cloud App and Config Developer Test Report.docx` -- developer-facing test
  report (unless `--json-only` is used)

The file names are fixed, so give each run its own `--output-dir`; a second run
into the same directory overwrites the first. A directory passed to
`ada-cloud-audit verify` is read non-recursively (only the `*.json` files
directly in it), so pass each run's directory to `verify` as its own argument, or
copy the results files into one directory under distinct names. `verify` warns
about any subdirectory holding `.json` files that it did not check.

The run metadata in the JSON records what was assessed and by whom:

- `scope` -- the account, subscription or project assessed (its `scope_id`
  identifies it). For Google Cloud, `scope_id` and `project_id` are the project
  ID that Cloud Resource Manager returns, even if `--project` was given the
  project number, which is recorded as `project_number`;
- `principal` -- the identity the tool ran as;
- `started_at` and `finished_at` -- when the run began and ended (UTC);
- `lab_name` -- from `--lab-name`;
- `list_sha256` -- a hash of the requirement list the run used.

A signed results file also has a `signature` field (see below).

DOCX generation requires the report templates in
`Submission Forms and Templates/Lab Templates/`.

DOCX reports are deprecated and will be removed in a later release.
`assessment_results.json` is the tool's complete record of a run.

The run stops without writing results if the packaged requirement list cannot
be loaded or checked, or if the tool cannot identify the account, subscription
or project it is running against.

## Signing results

A lab can sign each results file so that a reviewer can check it was not
changed after the run. Signing uses an Ed25519 key pair.

Create a key pair once:

```bash
ada-cloud-audit keygen --out-dir ./keys --name my-lab
```

This writes `my-lab.key` (private) and `my-lab.pub` (public) and prints the
public key's fingerprint. **The private key stays with the lab.** Only the
public key is given to the reviewer.

Sign a run by passing the path of the private key file, or by setting
`ADA_EVIDENCE_SIGNING_KEY` to that path:

```bash
ada-cloud-audit --signing-key ./keys/my-lab.key --output-dir ./results/account-1
```

Both settings take a path, never the key itself. A value that looks like key
content (it contains a line break, `-----BEGIN` or the start of a base64
Ed25519 private key) is refused without being printed, so a key held in a CI
variable does not end up in the job log; write it to a file readable only by the
job and pass that file's path.

The key is loaded before the tool contacts the cloud provider, so a bad key
path stops the run at once. Without a key the tool still writes the results,
but prints a warning, before the run and again after the results file is
written, that the file is unsigned and will fail `verify`.

Text in the results that has no UTF-8 form (for example a lone surrogate in a
cloud API's answer) is written, and signed, as `?`.

## Checking results files

A reviewer checks results files with `verify`. It reads only the files and the
trusted-keys file; it needs no cloud credentials and none of the Azure or Google
Cloud extras.

The trusted-keys file lists each lab's public key:

```json
{
  "keys": [
    {"lab_name": "Example Security Lab", "public_key": "<base64 of the raw 32-byte public key>"}
  ]
}
```

The `public_key` value is the base64 text in the lab's `.pub` file. One key may
not be listed under two lab names.

```bash
ada-cloud-audit verify ./results/account-1 ./results/account-2/assessment_results.json \
  --trusted-keys trusted_keys.json --out-dir ./verify-output
```

For each file it prints `VERIFIED <file> (<lab>)` or `FAILED <file>: <reason>`.
A `rollup.json` in a directory argument is not checked and is reported as
`SKIPPED <file>: roll-up file`. The reasons are:

- `unreadable` -- the file is missing, is not valid JSON, or repeats a key;
- `unsupported format_version` -- the file is in a format this version of the
  tool does not read;
- `unsigned` -- the file has no signature;
- `untrusted key` -- the signature is by a key that is not in the trusted-keys
  file;
- `invalid signature` -- the file was changed after signing, or the signature
  is malformed (including a signature with members other than `algorithm`,
  `key_fingerprint` and `value`, which the signature does not cover);
- `list mismatch` -- the run used a different requirement list from the one in
  this version of the tool;
- `requirement IDs differ` -- the results are missing requirements, or hold
  extra or duplicate ones, compared with the list (the message names them).

Exit codes: `0` if every file verified (and nothing is missing from the scope
manifest), `1` if any file failed, a run could not be placed in the roll-up, or
a manifest unit has no run, and `2` if `verify` could not start (for example a
bad trusted-keys file, an unreadable manifest, or no results files found) or
could not write the roll-up.

### Roll-up

When every file verifies, `verify` combines the runs and writes two files to
`--out-dir` (default `./verify-output`), replacing any earlier ones:

- `rollup.json` -- the runs, any files superseded by a later run, warnings, a
  per-scope count of verdicts, and for every requirement its result in each
  scope and an `overall` value. Each run and superseded file records the
  `tool_version` that produced it (`null` if the run does not say) and the
  `key_fingerprint` of the key that signed it; the top-level `tool_version` is
  that of the tool running `verify`;
- `rollup.csv` -- one row per requirement and one column per scope
  (`<provider>:<scope_id>`), for a spreadsheet.

A requirement's `overall` is `retired` if the list retires it, otherwise `fail`
if any scope failed, `incomplete` if any scope is inconclusive or manual, and
`no_failures_found` if not. `NA` does not make a requirement incomplete.

If two runs cover the same provider and scope, the one that finished last is
used and the other is listed as superseded. Each run is attributed to the lab
whose key signed it. `verify` warns when the run's own `lab_name` differs or is
empty. If any file fails, no roll-up is written; if one from an earlier run is
in `--out-dir`, `verify` warns that it was not updated. The two files are
replaced together: if either cannot be written (for example because `rollup.csv`
is open in a spreadsheet), `verify` keeps the earlier files, prints an error and
exits `2`.

### Scope manifest

With `--scope FILE`, `verify` also checks that every scope unit expected has a
run. The manifest is a CSV file with a header row containing the columns
`provider` (`aws`, `azure` or `gcp`) and `scope_id` (the account ID,
subscription ID or project ID; for Google Cloud the project ID, not the project
number). Other columns are ignored, and values are trimmed.

```csv
provider,scope_id
aws,111122223333
azure,00000000-0000-0000-0000-000000000000
gcp,my-gcp-project
```

A unit in the manifest with no run is printed as `MISSING <provider>:<scope_id>`,
no roll-up is written, and the exit code is `1`. A run for a unit that is not in
the manifest only produces a warning, which is also recorded in the roll-up.

## Running tests

```bash
pip install -e "./cloud-assessment[azure,gcp,dev]"
pytest cloud-assessment/tests/ -v
```
