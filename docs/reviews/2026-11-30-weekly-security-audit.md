# Weekly Security Audit — envault-cli

**Reviewer:** Automated weekly static security review
**Date:** 2026-11-30
**Codebase:** `main` @ `922a4a7` (0.3.0 + #135 lockfile bump); remediations on this PR
**Scope:** `src/envault/`, `infra/cdk/`, `.github/workflows/`, `.pre-commit-config.yaml`,
tests, dependency manifests. Static analysis only — no exploit code, no execution of
untrusted payloads, no fetches of URLs found in the repo.

0.3.0 (#129) is on `main`. This weekly does **not** re-land 0.2.0 drafts #110–#130.

---

## Executive summary

The 0.3.0 cryptographic core still holds: key commitment, discovery confined to trusted
accounts, keyed HMAC file identifiers, checksum and VerifyMac before publication, and
SHA-pinned GitHub Actions. This week's findings were around that core: empty stored
encryption context was a vacuous subset match, S3 downloads reopened a 0600 temp at umask
permissions, migrate wrote CURRENT then the audit event as two PutItems, and a few IaC/CI
hardening gaps (bucket owner enforced, deny non-KMS uploads, checkout credentials,
pre-commit SHA pins).

**This scan (on `main` before remediations):** 0 Critical, 0 High, 9 Medium, 6 Low, 1 Info

**After this PR:** those items closed. Residuals from earlier reviews are unchanged
(see [SECURITY_AUDIT.md](../../SECURITY_AUDIT.md)).

---

## Medium

### W-M1 — Empty stored encryption context matches any ciphertext

- **Severity:** Medium
- **Location:** `src/envault/crypto.py` (`verify_encryption_context`, ~95–113);
  `src/envault/cli.py` (`_require_stored_context`)
- **Issue:** The check is a subset match. An empty map stored in DynamoDB matched any
  header, so a table writer who cleared application keys dropped AAD binding.
- **Impact:** A substituted ciphertext whose plaintext still hashes/MACs as expected
  would no longer be bound to purpose, file name, or key alias.
- **Fix:** Refuse an empty expected context. Content-addressed rows must store the four
  application keys (non-empty). Migrated rows must still be non-empty.
  `migrate` refuses SDK-only (`aws-crypto-*`) context.

### W-M2 — `download_file` reopened the 0600 temp at umask permissions

- **Severity:** Medium
- **Location:** `src/envault/s3.py` (`S3Store.download_file`)
- **Issue:** `mkstemp` is 0600, but `boto3.download_file` reopened the path and created
  it at umask (often 0666), then chmod'd after the write.
- **Impact:** A co-tenant could read ciphertext (or, after decrypt, the dest) during the
  window. Issue #51 H-1 structurally still true on 0.3.0.
- **Fix:** Write `GetObject` into the mkstemp fd (never reopen), `fsync`, then
  `os.replace`. Refuse a symlink destination. Dest is 0600 from creation.

### W-M3 — `migrate` wrote CURRENT then the audit event

- **Severity:** Medium
- **Location:** `src/envault/cli.py` (`migrate`); `src/envault/state.py`
- **Issue:** A failed event write left a CURRENT row. Retry then hit
  `StateConflictError` and never backfilled the audit event.
- **Impact:** Imported files with no ENCRYPT event; operators cannot tell from the
  table that migrate ran.
- **Fix:** `put_migrated_record` uses `TransactWriteItems` (insert-only CURRENT +
  EVENT). Dry-run does not construct `StateStore`.

### W-M4 — `decrypt_file` did not refuse a symlink dest before `mkstemp`

- **Severity:** Medium
- **Location:** `src/envault/crypto.py` (`decrypt_file`)
- **Issue:** `os.replace` of `.part` onto a symlink dest replaces the symlink inode, but
  the dest was not checked until after plaintext was written to the sibling.
- **Impact:** Confused destination; TOCTOU if a symlink is swapped in.
- **Fix:** `_refuse_symlink_destination` before `mkstemp` and again before `os.replace`.
  Ciphertext is opened with `open_regular_nofollow`.

### W-M5 — `_zero_fill` write open followed a swapped symlink

- **Severity:** Medium
- **Location:** `src/envault/fileutils.py` (`_zero_fill`)
- **Issue:** Probe used `O_NOFOLLOW`; the write handle used `Path.open`, which follows.
- **Impact:** A symlink swapped in after the probe could be followed; a FIFO could hang
  the process. Inode check blocked zeroing a different inode.
- **Fix:** Write fd is `O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.

### W-M6 — Data bucket did not enforce bucket-owner object ownership

- **Severity:** Medium
- **Location:** `infra/cdk/stacks/envault_stack.py` (data bucket)
- **Issue:** Default object ownership allows a writer to set an object ACL that the
  bucket owner cannot read.
- **Impact:** A PutObject with a canned ACL could hide ciphertext from the account.
- **Fix:** `object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED` on the data
  bucket. The access-logs bucket stays ObjectWriter: CDK delivers logs with
  `LogDeliveryWrite`, which BucketOwnerEnforced rejects.

### W-M7 — PutObject without SSE-KMS was accepted

- **Severity:** Medium
- **Location:** `infra/cdk/stacks/envault_stack.py` (data bucket policy)
- **Issue:** Bucket default encryption is SSE-KMS, but a PutObject that omits the
  header or asks for AES256 was still accepted.
- **Impact:** An object under `encrypted/` could land without the CMK.
- **Fix:** Deny `s3:PutObject` on `encrypted/*` unless
  `s3:x-amz-server-side-encryption` is `aws:kms`.

### W-M8 — Pre-commit hooks were tag-pinned, not SHA-pinned

- **Severity:** Medium
- **Location:** `.pre-commit-config.yaml`
- **Issue:** `rev:` was a moving tag (`v1.5.0`, `v0.17.6`, `v4.6.0`). A retagged
  release would run unreviewed hook code on developer machines.
- **Impact:** Supply-chain: malicious hook on commit.
- **Fix:** Pin to commit SHAs with the tag in a comment:
  detect-secrets `01886c8a…` (v1.5.0), ruff-pre-commit `9026c912…` (v0.17.6),
  pre-commit-hooks `2c9f8759…` (v4.6.0).

### W-M9 — `sts:GetCallerIdentity` IAM5 suppression did not match the finding

- **Severity:** Medium
- **Location:** `infra/cdk/stacks/envault_stack.py` (cdk-nag on `EnvaultUserPolicy`)
- **Issue:** `applies_to` named `Action::sts:GetCallerIdentity`; cdk-nag reports
  `IAM5[Resource::*]` for that statement, so synth `--strict` failed (or the
  finding was unsuppressed).
- **Impact:** Either a red CDK gate, or a temptation to unscope the suppression.
- **Fix:** `applies_to=["Resource::*"]` with a reason that this is the only
  `Resource *` on the policy. A new `kms:*` / `key/*` wildcard is still reported
  (`test_unexpected_wildcard_in_user_policy_is_reported`).

---

## Low

### W-L1 — ISO partitions failed closed as `aws`

- **Severity:** Low
- **Location:** `src/envault/config.py` (`partition_for_region`)
- **Issue:** Only `aws` / `aws-us-gov` / `aws-cn`. An ISO region mapped to `aws`, so
  discovery and `id_key_arn` checks refused the real partition.
- **Impact:** ISO deployments could not decrypt or verify identifiers.
- **Fix:** Prefixes `us-iso-` / `us-isob-` / `us-isof-` / `eu-isoe-` (longest first).

### W-L2 — Encrypt client omitted `max_encrypted_data_keys=1`

- **Severity:** Low
- **Location:** `src/envault/crypto.py` (`encrypt_fd`)
- **Issue:** Decrypt already limited encrypted data keys to 1; encrypt did not.
- **Impact:** Low: encrypt uses `StrictAwsKmsMasterKeyProvider` with one `key_id`.
- **Fix:** Set `max_encrypted_data_keys=1` on the encrypt client too.

### W-L3 — `rotate-key` created temps before validating the record

- **Severity:** Low
- **Location:** `src/envault/cli.py` (`_rotate_records`)
- **Issue:** Scratch files were created, then `_check_record` ran.
- **Impact:** Invalid rows still got temps; `_Scratch` cleaned them. Extra disk use
  and a larger window.
- **Fix:** `_check_record` (S3 key scheme, stored context) before any `scratch.file`.

### W-L4 — `actions/checkout` left `persist-credentials` at the default

- **Severity:** Low
- **Location:** `.github/workflows/ci.yml`, `.github/workflows/publish.yml`
- **Issue:** Default is to persist `GITHUB_TOKEN` in `.git` for later steps.
- **Impact:** A compromised later step in a `contents: read` job could use the token.
- **Fix:** `persist-credentials: false` on every checkout.

### W-L5 — `migrate --dry-run` still built a `StateStore`

- **Severity:** Low
- **Location:** `src/envault/cli.py` (`migrate`)
- **Issue:** Constructing the store opens a DynamoDB client; dry-run must not write,
  and did not, but still needed table credentials.
- **Impact:** Dry-run against a missing table failed; credentials were required.
- **Fix:** `store = None if dry_run else StateStore(...)`.

---

## Informational

### W-I1 — Stale pip-audit ignore for GHSA-464c-974j-9xm6

- **Severity:** Informational
- **Location:** `.github/workflows/ci.yml`, `.github/workflows/publish.yml`, `README.md`
- **Issue:** aws-cdk-lib before 2.253.0 inverted CodeBuild S3 log encryption. The lock
  is 2.278.0; the stack has no CodeBuild project.
- **Impact:** None; the ignore hid a resolved advisory.
- **Fix:** Drop `--ignore-vuln GHSA-464c-974j-9xm6`.

---

## Residuals (not new; do not re-flag as Critical)

| ID | Finding | Why it stays |
|----|---------|--------------|
| H-C | `exec` inherits AWS credentials by default | Accepted; `--clean-env` and a warning |
| M-B | CDK L2 `kms.Key` default root `kms:*` | Switching live keys to `CfnKey` replaces them |
| L-1 | GSI projections `ALL` | Changing it replaces the table |
| L-2 | Access logs bucket uses S3-managed SSE | Accepted; ObjectWriter for log-delivery ACL |
| L-3 | No MFA Delete | Needs root credentials post-deploy |
| L8 | DynamoDB audit is client-side | CloudTrail is authoritative |
| — | Legacy SHA-256 identifiers | Kept for pre-0.3.0 rows |
| — | GenerateMac / VerifyMac oracles | Same principals who may decrypt |
| — | Name lookups trust the table | Keyed rows still VerifyMac the plaintext |

---

## Verification

- `ruff check` / `ruff format --check` / `mypy src/envault/` clean
- Unit tests: `pytest tests/unit/` (moto), Python 3.12
- CDK assertion tests: `python -m pytest` from `infra/cdk`
- Inspectors: crypto-safety and migration-safety (static) PASS with residuals noted
  in automation memory
