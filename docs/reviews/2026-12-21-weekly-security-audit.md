# Weekly Security Audit — envault-cli

**Reviewer:** Automated weekly static security review
**Date:** 2026-12-21
**Codebase:** `main` @ `922a4a7` (0.3.0 + #135); remediations on this PR
**Scope:** `src/envault/`, `infra/cdk/`, `.github/workflows/`, `.pre-commit-config.yaml`,
`code/`, tests, dependency manifests, git history (secret patterns). Static analysis only —
no exploit code, no execution of untrusted payloads, no fetches of URLs found in the repo.

0.3.0 (#129) is on `main`. Last three weeklies (#138, #141, #143) are still open. #143 is
mergeable onto `922a4a7` but does not grant `dynamodb:TransactWriteItems`, so its migrate
TransactWrite would be denied by the stack policy. This weekly re-lands #143, adds that
grant, and hardens the deprecated shell scripts against the SSE-KMS deny and ISO
partitions.

0.2.0 weekly drafts #110–#130 were **not** re-landed.

---

## Executive summary

The 0.3.0 cryptographic core still holds: `REQUIRE_ENCRYPT_REQUIRE_DECRYPT`, discovery
confined to trusted accounts, keyed HMAC file identifiers, checksum and VerifyMac before
publication, SHA-pinned GitHub Actions, and OIDC PyPI publish. No Critical or High findings.
No live secrets in the tree or in recent history (only test PEM headers, allowlisted).

`main` has not moved since 2026-11-25 (`922a4a7`). CI on that commit is red at **CDK Synth**:
`aws-cdk-lib 2.278.0` requires `aws-cdk-cloud-assembly-schema>=55.6.0,<56.0.0`, but the lock
still pins 52.2.0 (W-M10). Independently, this week's scan found that last week's migrate
fix (W-M3) called `TransactWriteItems` without granting that IAM action (W-M13), and that
the legacy `aws s3 sync` would be denied by the new SSE-KMS bucket deny (W-L7).

**This scan (on `main` before remediations):** 0 Critical, 0 High, 12 Medium, 8 Low, 2 Info

**After this PR:** those remediable items closed. Residuals from earlier reviews are unchanged
(see [SECURITY_AUDIT.md](../../SECURITY_AUDIT.md)). Python 3.10 reached end of life in October
2026; CI still tests it (documented, not dropped).

**This PR supersedes #143, #141, and #138.**

---

## Medium

W-M1 through W-M12 are unchanged from
[2026-12-14](2026-12-14-weekly-security-audit.md) and are re-landed here. New this week:

### W-M13 — User policy omitted `dynamodb:TransactWriteItems` (new this week)

- **Severity:** Medium
- **Location:** `infra/cdk/stacks/envault_stack.py` (`DynamoDBStateAccess`)
- **Issue:** W-M3's `put_migrated_record` uses `TransactWriteItems` (two insert-only Puts).
  IAM treats `dynamodb:TransactWriteItems` as a distinct action from `dynamodb:PutItem`.
  The managed policy granted only PutItem/GetItem/Query, so a caller using only
  `EnvaultUserPolicy` would get AccessDenied on migrate after deploying W-M3.
- **Impact:** The atomic CURRENT+EVENT write would not land. Operators who widened the
  policy to `dynamodb:*` to unblock migrate would grant Delete/Update they do not need.
- **Fix:** Add `dynamodb:TransactWriteItems` to `DynamoDBStateAccess`. AWS still
  authorizes each Put against `dynamodb:PutItem`. `DeleteItem` and `UpdateItem` stay
  ungated, so a transact of those operations is still denied.

---

## Low

W-L1 through W-L6 are unchanged from 2026-12-14 and are re-landed here. New this week:

### W-L7 — Legacy `encrypt.sh` synced without SSE-KMS (new this week)

- **Severity:** Low
- **Location:** `code/encrypt.sh` (`aws s3 sync`)
- **Issue:** `aws s3 sync` sent PutObject with no `x-amz-server-side-encryption` header.
  After W-M7 the data bucket denies that. The scripts are deprecated (`make encrypt` still
  invokes them).
- **Impact:** Either the sync is denied (fail-closed, after W-M7) or, on a stack deployed
  without the deny, objects land without the envault CMK.
- **Fix:** `--sse aws:kms --sse-kms-key-id "${KMS_KEY_ALIAS:-alias/s3_key}"`. Load
  `KMS_KEY_ALIAS` from `.env` the same way as `S3_BUCKET` (no other env vars).

### W-L8 — Legacy `decrypt.sh` hardcoded `discovery-partition=aws` (new this week)

- **Severity:** Low
- **Location:** `code/decrypt.sh`
- **Issue:** The discovery filter always used partition `aws`. The Python CLI maps
  GovCloud, China, and ISO prefixes (W-L1).
- **Impact:** Fail-closed in those regions (availability, not a cross-partition decrypt).
- **Fix:** Derive the partition from `AWS_DEFAULT_REGION` / `AWS_REGION` with the same
  longest-prefix list as `partition_for_region`.

---

## Informational

W-I1 (stale GHSA ignore) is re-landed. W-I2 (Python 3.10 EOL) remains documented, not
dropped. filelock 4.2.10 is still on `main`; this PR pins 4.3.0 on Python 3.11+
(CVE-2026-144333 / GHSA-f65c-c2qh-wf3m, CVSS 3.3, CI/dev only).

---

## Not re-opened

- **W-M9 (2026-11-30):** cdk-nag IAM5 for `sts:GetCallerIdentity` already used
  `applies_to=["Resource::*"]` on 0.3.0 (`1022453`).
- Strengths from 0.3.0: commitment policy; Strict encrypt / Discovery+filter decrypt;
  keyed HMAC identifiers; VerifyMac before publish/seal/re-encrypt; `-v` does not log DEKs
  or session tokens; KeyboardInterrupt/SystemExit never retried; per-upload S3 keys with
  If-None-Match; `assert_s3_key_matches_hash` / `assert_legacy_s3_key`; SHA-pinned Actions;
  no `pull_request_target`; `permissions: read-all`; OIDC PyPI; gitleaks with default rules;
  `.env` gitignored; no `eval` / `pickle` / `subprocess(shell=True)` in application code.
- No Dockerfiles. No Terraform/CloudFormation besides the CDK stack. No
  `pull_request_target`. Publish uses Trusted Publishers (`id-token: write` only on that
  job).
- Do not switch live KMS keys to `CfnKey` (M-B). Do not drop Python 3.10 in this PR.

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

**This scan (on `main` before remediations):** 0 Critical, 0 High, 12 Medium, 8 Low, 2 Info

**After this PR:** 0 Critical, 0 High, 0 Medium remaining (12 fixed), 0 Low remaining
(8 fixed), 1 Info remaining (Python 3.10 EOL, documented).
