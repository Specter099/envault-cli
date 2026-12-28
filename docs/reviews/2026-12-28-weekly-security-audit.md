# Weekly Security Audit — envault-cli

**Reviewer:** Automated weekly static security review
**Date:** 2026-12-28
**Codebase:** `main` @ `18f7e56` (0.3.0 + #148 + Dependabot); remediations on this PR
**Scope:** `src/envault/`, `infra/cdk/`, `.github/workflows/`, `.pre-commit-config.yaml`,
`code/`, tests, dependency manifests, git history (secret patterns). Static analysis only —
no exploit code, no execution of untrusted payloads, no fetches of URLs found in the repo.

0.3.0 (#129) and the 2026-12-21 remediations (#148) are on `main`. Dependabot then landed
cdk-nag 3.1.0 (#133), aws-cdk-lib 2.279.0 (#149), python-dateutil 3.0.0 (#136), and
SHA-pinned Action bumps. CI on `18f7e56` is green (run 242), including cdk-synth and
pip-audit. 0.2.0 weekly drafts #110–#130 were **not** re-landed.

---

## Executive summary

The 0.3.0 cryptographic core still holds: `REQUIRE_ENCRYPT_REQUIRE_DECRYPT`, discovery
confined to trusted accounts, keyed HMAC file identifiers, checksum and VerifyMac before
publication, SHA-pinned GitHub Actions, and OIDC PyPI publish. No Critical or High findings.
No live secrets in the tree or in recent history (only test PEM headers, allowlisted).

This week's scan started from `main` after #148, so W-M1–W-M13 and W-L1–W-L8 are already
present. New leftovers of those remediations, plus the partition work from W-L1:

- IAM `kms:ViaService` and the CloudWatch alarm principal still hardcode commercial
  `amazonaws.com` (W-L9);
- DynamoDB throttle and system-error alarms still omit `TransactWriteItems` (W-L10),
  the API W-M13 granted for migrate;
- migrate's `TransactionCanceledException` (throttled or conflicting transact) is not
  in the retry policy (W-L11).

cdk-nag 3.1.0's "acknowledge a rule by base id" feature is **not** used. The three IAM5
acknowledgments remain finding-specific, and `test_unexpected_wildcard_in_user_policy_is_reported`
still fails synth on a new `kms:*:*:key/*` resource. aws-cdk-lib 2.279.0 still writes
cloud-assembly-schema 55.x; CLI 2.1149.0 is still the right pin.

**This scan (on `main` before remediations):** 0 Critical, 0 High, 0 Medium, 3 Low, 2 Info

**After this PR:** those remediable items closed. Residuals from earlier reviews are unchanged
(see [SECURITY_AUDIT.md](../../SECURITY_AUDIT.md)). Python 3.10 reached end of life in October
2026; CI still tests it (documented, not dropped).

---

## Low

### W-L9 — `KmsViaStorageServices` and CloudWatch principals hardcode commercial DNS

- **Severity:** Low
- **Location:** `infra/cdk/stacks/envault_stack.py` (`KmsViaStorageServices`,
  `EnvaultOpsTopic` / ops-topic key policy)
- **Issue:** `kms:ViaService` used `s3.{region}.amazonaws.com` and
  `dynamodb.{region}.amazonaws.com`. The alarm publisher was
  `cloudwatch.amazonaws.com`. China uses `amazonaws.com.cn`; ISO partitions use
  other suffixes. The CLI already maps those partitions (W-L1); the stack IAM
  did not.
- **Impact:** Fail-closed in those partitions: SSE-KMS Put/Get is denied, and
  alarms cannot publish. Operators who "fix" it by dropping ViaService or using
  `Resource: *` would grant more than the CLI needs.
- **Fix:** `s3.{region}.{url_suffix}` and `dynamodb.{region}.{url_suffix}`
  (`AWS::URLSuffix`). CloudWatch principal is `cloudwatch.{url_suffix}`.

### W-L10 — DynamoDB alarms omitted `TransactWriteItems`

- **Severity:** Low
- **Location:** `infra/cdk/stacks/envault_stack.py` (`DynamoThrottleAlarm`,
  `DynamoSystemErrorAlarm`)
- **Issue:** After W-M13, migrate writes CURRENT+EVENT with `TransactWriteItems`.
  The throttle alarm watched only `PutItem`. The system-error expression summed
  PutItem, GetItem, and Query.
- **Impact:** A throttle or SystemErrors spike on migrate would not page. The
  other CLI commands still alarm on PutItem.
- **Fix:** Include `TransactWriteItems` in both alarms. Throttle uses a math
  expression over PutItem + TransactWriteItems so the construct stays one alarm.

### W-L11 — migrate did not retry a canceled transact

- **Severity:** Low
- **Location:** `src/envault/retry.py` (`THROTTLING_ERROR_CODES`);
  `src/envault/state.py` (`_put_migrated_items`)
- **Issue:** DynamoDB returns `TransactionCanceledException` when a transact
  item is throttled or conflicts. That code was not in the retry policy.
  `TransactionInProgressException` already was. ConditionalCheckFailed on
  CURRENT is converted to `StateConflictError` first (`never=`), so conflicts
  with an existing row are still not retried.
- **Impact:** A transient transact cancel failed migrate on the first attempt
  after three seconds of no backoff, leaving no CURRENT row (atomic) but
  forcing the operator to rerun.
- **Fix:** Add `TransactionCanceledException` to `THROTTLING_ERROR_CODES`.

---

## Informational

### W-I3 — IAM5 DynamoDB acknowledgment omitted `TransactWriteItems` (new this week)

- **Severity:** Informational
- **Location:** `infra/cdk/stacks/envault_stack.py` (IAM5 acknowledgment on
  `table/index/*`)
- **Issue:** The justification still said the policy "only allows
  PutItem/GetItem/Query" after W-M13 added `TransactWriteItems`.
- **Impact:** None on the running policy. A later reviewer could take the
  comment as the grant list and miss the transact action.
- **Fix:** Name PutItem, TransactWriteItems, GetItem, and Query in the reason.

W-I2 (Python 3.10 EOL) remains documented, not dropped. The 3.10 slice of the
universal lock still pins filelock 4.1.0.

---

## Not re-opened

- W-M1 through W-M13 and W-L1 through W-L8 from
  [2026-12-21](2026-12-21-weekly-security-audit.md) are on `main` (#148).
- cdk-nag 3.1.0 (#133) rewrote suppressions as `cdk.Validations` acknowledgments.
  They are still scoped to one IAM5 finding each, not the rule's base id.
- aws-cdk-lib 2.279.0 (#149) still requires cloud-assembly-schema 55.x; CLI
  2.1149.0 is unchanged.
- python-dateutil 3.0.0 (#136) is a transitive pin (botocore). pip-audit on
  Python 3.12 is green. The CDK lock independently pins 4.0.0 (Python 3.12 only).
- Strengths from 0.3.0: commitment policy; Strict encrypt / Discovery+filter
  decrypt; keyed HMAC identifiers; VerifyMac before publish/seal/re-encrypt;
  `-v` does not log DEKs or session tokens; KeyboardInterrupt/SystemExit never
  retried; per-upload S3 keys with If-None-Match; `assert_s3_key_matches_hash` /
  `assert_legacy_s3_key`; SHA-pinned Actions; no `pull_request_target`;
  `permissions: read-all`; OIDC PyPI; gitleaks with default rules; `.env`
  gitignored; no `eval` / `pickle` / `subprocess(shell=True)` in application
  code.
- No Dockerfiles. No Terraform/CloudFormation besides the CDK stack.
- Do not switch live KMS keys to `CfnKey` (M-B). Do not drop Python 3.10 in
  this PR.

---

## Residuals (unchanged)

- `exec` inherits AWS credentials unless `--clean-env` (H-C, accepted).
- CDK L2 `kms.Key` default root `kms:*` (M-B). Do not switch live keys to `CfnKey`.
- GSI projection `ALL` (table replacement). Access-logs S3-managed SSE + ObjectWriter.
- No MFA Delete. L8 client-side audit. Legacy SHA-256 rows.
- GenerateMac/VerifyMac oracles. Name lookups trust the table.
- migrate still copies a legacy `sha256` encryption-context key into a keyed record until
  `rotate-key`.
- SIGKILL leftovers. Superseded objects stay current (no delete grant).
- Python 3.10 EOL (W-I2); 3.10 lock pins filelock 4.1.0.
- W-M7 requires SSE-KMS but not a specific key id, because clients send aliases.

---

## Summary count

**This scan (on `main` before remediations):** 0 Critical, 0 High, 0 Medium, 3 Low, 2 Info

**After this PR:** 0 Critical, 0 High, 0 Medium remaining, 0 Low remaining (3 fixed),
1 Info remaining (Python 3.10 EOL, documented; W-I3 fixed).
