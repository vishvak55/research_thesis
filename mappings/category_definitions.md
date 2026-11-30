# Misconfiguration category definitions

The seven categories are adapted from the policy categories of Verdet et al. (2025). These are the definitions applied by the
stages: the first line of each `policies/rego/<category>.rego` file, the tie-break rules in the `_method`
field of `checkov_ids.json` and `tfsec_ids.json`, and the mapping notes in `cis_checklist_selection.csv`.

A rule, check or pattern belongs to the one category whose definition matches what it tests. One that matches none is
left out (for example password policies, backups, versioning, deletion protection, IMDS, WAF).

| Category | Definition (the examples are illustrations, not extra rules) |
|---|---|
| `public_storage` | Data stores whose contents anyone can reach: a public ACL, a resource policy that allows any principal, a public share of stored data (for example a snapshot), or a "publicly accessible" flag on a data store. |
| `overpermissive_access` | Identity policies broader than needed, admin-level managed policies, open role trust, and resource policies on non-storage resources that allow any principal. Also missing authorisation on API Gateway methods and Lambda function URLs, and IAM users with policies attached directly. |
| `encryption_at_rest` | Stored data not encrypted, or not encrypted with a KMS key where the cited control requires one. Key rotation for customer-managed keys belongs here. |
| `encryption_in_transit` | Plaintext or weak TLS between clients, services and data stores: HTTP listeners without a redirect to HTTPS, TLS not enforced by a parameter or policy, outdated TLS policies. |
| `network_exposure` | Network paths open to the internet: security-group, network-ACL or prefix-list rules that admit 0.0.0.0/0 or ::/0 on sensitive ports, public IP addresses, a permissive default security group, and "publicly accessible" flags on services that are not data stores (MQ, MSK, Transfer, MWAA, OpenSearch or Redshift outside a VPC). |
| `weak_logging` | Logging or monitoring disabled, incomplete or too short-lived: audit, access, flow and execution logs; CloudTrail scope and validation; X-Ray tracing and metric monitoring (GuardDuty, Config, alarms, enhanced or detailed monitoring). |
| `hardcoded_secrets` | Credentials written as literal values in the Terraform source, including literals that reach a sensitive argument through another resource or a variables file. |

Tie-break rules (from the mapping files):
- Checks that require a customer-managed key go to `encryption_at_rest`.
- X-Ray tracing and metric-monitoring checks go to `weak_logging`.
- "Publicly accessible" flags on data stores go to `public_storage`; on other services, to `network_exposure`.
- Missing authorisation on API Gateway or Lambda URLs goes to `overpermissive_access`.
- Overlap between stages: the checklist maps CIS 2.21 (wildcard principal) to `overpermissive_access` only, while the scanner
  mappings and the OPA policies put a wildcard principal on a data store under `public_storage`.
