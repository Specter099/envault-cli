# Weekly Security Audit — envault-cli

**Reviewer:** Automated weekly static security review
**Date:** 2026-12-07
**Codebase:** `main` @ `922a4a7` (0.3.0 + #135); remediations on this PR
**Scope:** `src/envault/`, `infra/cdk/`, `.github/workflows/`, `.pre-commit-config.yaml`,
`code/`, tests, dependency manifests, git history (secret patterns). Static analysis only —
no exploit code, no execution of untrusted payloads, no fetches of URLs found in the repo.

0.3.0 (#129) is on `main`. Last week's remediations (#138, 2026-11-30) were still open and
unmerged because **CDK synth is red on `main`**: the hashed CDK lock pins
`aws-cdk-cloud-assembly-schema==52.2.0` while `aws-cdk-lib==2.278.0` requires `>=55.6.0,<56`.
This weekly re-lands those remediations, fixes that lock, and adds two follow-ups.

0.2.0 weekly drafts #110–#130 were **not** re-landed.

---

## Executive summary

The 0.3.0 cryptographic core still holds: `REQUIRE_ENCRYPT_REQUIRE_DECRYPT`, discovery
confined to trusted accounts, keyed HMAC file identifiers, checksum and VerifyMac before
publication, SHA-pinned GitHub Actions, and OIDC PyPI publish. No Critical or High findings.

This week's independent scan of `main` reproduced every remediable item from 2026-11-30
(empty AAD subset-match, S3 download umask window, migrate CURRENT-then-EVENT, symlink
destinations, `_zero_fill` follow, data-bucket ownership and SSE-KMS deny, pre-commit tag
pins, ISO partitions, encrypt `max_encrypted_data_keys`, rotate-key temp order, checkout
credentials, dry-run `StateStore`). It also found:

- the CDK synth / cdk-nag gate has been failing on `main` since the aws-cdk-lib 2.278.0 bump
  (#131 / #135) because the hashed lock was not regenerated;
- the legacy `code/encrypt.conf` still omits `--max-encrypted-data-keys 1` (decrypt.conf has it).

**This scan (on `main` before remediations):** 0 Critical, 0 High, 9 Medium, 6 Low, 2 Info

**After this PR:** those remediable items closed. Residuals from earlier reviews are unchanged
(see [SECURITY_AUDIT.md](../../SECURITY_AUDIT.md)). Python 3.10 reached end of life in October
2026; CI still tests it (documented, not dropped).

---

## Medium

### W-M1 — Empty stored encryption context matches any ciphertext

- **Severity:** Medium
- **Location:** `src/envault/crypto.py` (`verify_encryption_context`); `src/envault/cli.py`
  (`_require_stored_context`)
- **Issue:** The check is a subset match. An empty map stored in DynamoDB matched any header,
  so a table writer who cleared application keys dropped AAD binding.
- **Impact:** A substituted ciphertext whose plaintext still hashes/MACs as expected would no
  longer be bound to purpose, file name, or key alias.
- **Fix:** Refuse an empty expected context. Content-addressed rows must store the four
  application keys (non-empty). Migrated rows must still be non-empty. `migrate` refuses
  SDK-only (`aws-crypto-*`) context.

### W-M2 — `download_file` reopened the 0600 temp at umask permissions

- **Severity:** Medium
- **Location:** `src/envault/s3.py` (`S3Store.download_file`)
- **Issue:** `boto3.download_file` created the dest at umask permissions (often 0644), then
  `chmod` 0600 after the write.
- **Impact:** A same-uid observer could read ciphertext during the window.
- **Fix:** Write `GetObject` into a sibling `.s3part` mkstemp fd (0600 from creation),
  `fsync`, then `os.replace`. Refuse a symlink destination.

### W-M3 — `migrate` wrote CURRENT then the audit event

- **Severity:** Medium
- **Location:** `src/envault/cli.py` (`migrate`); `src/envault/state.py`
- **Issue:** A failed event write left a CURRENT row. Retry then hit `StateConflictError`
  and never backfilled the audit event.
- **Impact:** Imported files with no ENCRYPT event; operators cannot tell from the table
  that migrate ran.
- **Fix:** `put_migrated_record` uses `TransactWriteItems` (insert-only CURRENT + EVENT).
  Dry-run does not construct `StateStore`.

### W-M4 — `decrypt_file` did not refuse a symlink dest before `mkstemp`

- **Severity:** Medium
- **Location:** `src/envault/crypto.py` (`decrypt_file`)
- **Issue:** The dest was not checked until after plaintext was written to the sibling
  `.part`. Ciphertext was opened with `path.open`, which follows a symlink.
- **Impact:** Confused destination; TOCTOU if a symlink is swapped in.
- **Fix:** `_refuse_symlink_destination` before `mkstemp` and again before `os.replace`.
  Ciphertext is opened with `open_regular_nofollow`.

### W-M5 — `_zero_fill` write open followed a swapped symlink

- **Severity:** Medium
- **Location:** `src/envault/fileutils.py` (`_zero_fill`)
- **Issue:** The probe used `O_NOFOLLOW`; the write handle used `path.open("r+b")`, which
  follows. A FIFO swapped in could hang the process.
- **Impact:** Best-effort delete could zero a file that is not the staging inode.
- **Fix:** Open the write handle with `O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.

### W-M6 — Data bucket did not enforce bucket-owner object ownership

- **Severity:** Medium
- **Location:** `infra/cdk/stacks/envault_stack.py` (`EnvaultBucket`)
- **Issue:** Without `BucketOwnerEnforced`, a PutObject with an ACL can leave the object
  owned by the writer.
- **Impact:** Another account that obtained write could retain object-owner control.
- **Fix:** `object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED` on the data bucket.
  The access-logs bucket stays ObjectWriter (S3 log-delivery ACL).

### W-M7 — PutObject without SSE-KMS was accepted

- **Severity:** Medium
- **Location:** `infra/cdk/stacks/envault_stack.py` (data bucket resource policy)
- **Issue:** Bucket default encryption is SSE-KMS, but a PutObject that omits the header or
  asks for AES256 is still accepted unless denied.
- **Impact:** A principal with `s3:PutObject` on `encrypted/*` could store objects that are
  not wrapped with the envault CMK.
- **Fix:** Deny `s3:PutObject` on `encrypted/*` unless
  `s3:x-amz-server-side-encryption=aws:kms`.

### W-M8 — Pre-commit hooks were tag-pinned, not SHA-pinned

- **Severity:** Medium
- **Location:** `.pre-commit-config.yaml`
- **Issue:** `rev: v1.5.0` / `v0.17.5` / `v4.6.0` can be moved by the tag owner. CI's ruff
  lock is 0.17.6 while the hook was still on the v0.17.5 tag.
- **Impact:** A compromised or retagged hook could run on developer machines.
- **Fix:** Pin to commit SHAs (`01886c8a` detect-secrets v1.5.0, `9026c912` ruff-pre-commit
  v0.17.6 matching the lock, `2c9f8759` pre-commit-hooks v4.6.0).

### W-M10 — CDK synth lock is uninstallable (new this week)

- **Severity:** Medium
- **Location:** `infra/cdk/requirements-ci.txt` lines 17–21
- **Issue:** Dependabot's aws-cdk-lib bump to 2.278.0 (#131) left
  `aws-cdk-cloud-assembly-schema==52.2.0`. aws-cdk-lib 2.278.0 requires
  `aws-cdk.cloud-assembly-schema>=55.6.0,<56.0.0`. CI's cdk-synth job fails at
  `pip install --require-hashes` (red on `main` @ `922a4a7` and on #138).
- **Impact:** cdk-nag and the CDK assertion tests (M10 alarms, L9 names, L10 ARN
  validation, IAM5 scoping) do not run on `main` or on PRs. A template regression would
  not be caught.
- **Fix:** Pin `aws-cdk-cloud-assembly-schema==55.7.0` with the hashed wheels (the version
  Dependabot already proposed in #132). Do not ignore the install; regenerate the lock from
  `requirements-dev.txt` after future aws-cdk-lib bumps.

---

## Low

### W-L1 — ISO partitions failed closed as `aws`

- **Severity:** Low
- **Location:** `src/envault/config.py` (`partition_for_region`)
- **Issue:** Only `us-gov-` and `cn-` mapped; `us-iso-*` / `eu-isoe-` were treated as
  `aws`, so discovery and `id_key_arn` checks refused those keys.
- **Impact:** Fail-closed in ISO regions (availability, not a cross-partition decrypt).
- **Fix:** Map `us-iso-` / `us-isob-` / `us-isof-` / `eu-isoe-` (longest prefix first).

### W-L2 — Encrypt client omitted `max_encrypted_data_keys=1`

- **Severity:** Low
- **Location:** `src/envault/crypto.py` (`encrypt_fd`)
- **Issue:** Decrypt already set the cap; encrypt used the SDK default.
- **Impact:** Defense in depth only (encrypt already uses a single Strict key id).
- **Fix:** Pass `max_encrypted_data_keys=1` on the encrypt client.

### W-L3 — `rotate-key` created temps before validating the record

- **Severity:** Low
- **Location:** `src/envault/cli.py` (`_rotate_records`)
- **Issue:** Scratch files were created, then `_check_record` refused a bad S3 key or
  identifier.
- **Impact:** Unnecessary temp files for a record that will not be rotated.
- **Fix:** `_check_record` first.

### W-L4 — `actions/checkout` persisted credentials

- **Severity:** Low
- **Location:** `.github/workflows/ci.yml`, `publish.yml`
- **Issue:** Default `persist-credentials: true` leaves `GITHUB_TOKEN` in `.git` for later
  steps.
- **Impact:** A compromised later step could push with the job token. Jobs are
  `contents: read` only except publish OIDC.
- **Fix:** `persist-credentials: false` on every checkout.

### W-L5 — `migrate --dry-run` still built a `StateStore`

- **Severity:** Low
- **Location:** `src/envault/cli.py` (`migrate`)
- **Issue:** Dry-run constructed the DynamoDB client (no writes).
- **Impact:** Unexpected AWS calls and credentials use during a parse-only run.
- **Fix:** `store = None if dry_run else StateStore(...)`.

### W-L6 — Legacy `encrypt.conf` omitted `--max-encrypted-data-keys 1` (new this week)

- **Severity:** Low
- **Location:** `code/encrypt.conf`
- **Issue:** `decrypt.conf` already has `--max-encrypted-data-keys 1`; `encrypt.conf` did
  not. The scripts are deprecated in favour of the Python CLI, but `make encrypt` still
  invokes them.
- **Impact:** Defense in depth only (`--wrapping-keys` names one key). Matches W-L2 for
  the Python client.
- **Fix:** Add `--max-encrypted-data-keys 1`.

---

## Informational

### W-I1 — Stale pip-audit ignore for GHSA-464c-974j-9xm6

- **Severity:** Informational
- **Location:** `.github/workflows/ci.yml`, `publish.yml`
- **Issue:** The ignore was for aws-cdk-lib &lt; 2.253.0 inverting CodeBuild
  `S3LoggingOptions.encrypted`. The lock is 2.278.0; the stack defines no CodeBuild
  project.
- **Impact:** A later CodeBuild resource would have been unaudited for that advisory.
- **Fix:** Drop the `--ignore-vuln` flag.

### W-I2 — Python 3.10 is past end of life (new this week)

- **Severity:** Informational
- **Location:** `pyproject.toml` (`requires-python = ">=3.10"`); `.github/workflows/ci.yml`
  test matrix
- **Issue:** CPython 3.10 reached end of life in October 2026. CI still tests 3.10, 3.11,
  and 3.12. SECURITY_AUDIT.md already noted that 3.10's lock pins filelock 4.1.0 (advisories
  fixed only in releases that need 3.11) and that venv-seeded setuptools on 3.10/3.11 is not
  in the lock.
- **Impact:** No runtime CVE in the published package from this alone. Remaining on 3.10
  keeps the filelock residual in 3.10 dev environments.
- **Fix:** Not changed here (dropping 3.10 is a breaking support decision). Plan a 0.4
  classifier/CI drop.

---

## Not re-opened

- **W-M9 (2026-11-30):** cdk-nag IAM5 for `sts:GetCallerIdentity` already used
  `applies_to=["Resource::*"]` on 0.3.0 (`1022453`). Last week's PR only clarified the
  reason string. Not counted as open this week.
- Strengths from 0.3.0: commitment policy; Strict encrypt / Discovery+filter decrypt;
  keyed HMAC identifiers; VerifyMac before publish/seal/re-encrypt; `-v` does not log DEKs
  or session tokens; KeyboardInterrupt/SystemExit never retried; per-upload S3 keys with
  If-None-Match; `assert_s3_key_matches_hash` / `assert_legacy_s3_key`; SHA-pinned Actions;
  no `pull_request_target`; `permissions: read-all`; OIDC PyPI; gitleaks with default rules;
  `.env` gitignored; no `eval` / `pickle` / `subprocess(shell=True)` in application code.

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
- Python 3.10 EOL (W-I2).

---

## Summary count

**This scan (on `main` before remediations):** 0 Critical, 0 High, 9 Medium, 6 Low, 2 Info

**After this PR:** 0 Critical, 0 High, 0 Medium remaining (9 fixed), 0 Low remaining
(6 fixed), 1 Info remaining (Python 3.10 EOL, documented).
