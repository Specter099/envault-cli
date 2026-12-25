#!/bin/bash
set -euo pipefail

echo "WARNING: These legacy shell scripts are deprecated. Use 'envault encrypt' instead." >&2

# Load only S3_BUCKET and KMS_KEY_ALIAS from .env to avoid leaking other
# credentials to subprocesses. KMS_KEY_ALIAS is the SSE-KMS key for the sync:
# the data bucket denies PutObject unless SSE-KMS is in the request.
if [[ -f "../.env" ]]; then
    _s3_val="$(grep -E '^S3_BUCKET=' "../.env" | head -1 | cut -d= -f2-)"
    [[ -n "${_s3_val}" ]] && S3_BUCKET="${_s3_val}"
    unset _s3_val
    _kms_val="$(grep -E '^KMS_KEY_ALIAS=' "../.env" | head -1 | cut -d= -f2-)"
    [[ -n "${_kms_val}" ]] && KMS_KEY_ALIAS="${_kms_val}"
    unset _kms_val
fi

INPUT_DIR="../encrypt"
OUTPUT_DIR="../encrypted"
LOG_FILE="../logs/encryption.log"

# Create logs directory if it doesn't exist
mkdir -p "../logs"

log() {
    echo "[$(date -Iseconds)] $1" | tee -a "$LOG_FILE"
}

# Validate S3_BUCKET is set
if [[ -z "${S3_BUCKET:-}" ]]; then
    log "ERROR: S3_BUCKET is not set. Configure it in .env"
    exit 1
fi

# Validate input directory
if [[ ! -d "$INPUT_DIR" ]]; then
    log "ERROR: Input directory $INPUT_DIR does not exist"
    exit 1
fi

if [[ -z "$(ls -A "$INPUT_DIR" 2>/dev/null)" ]]; then
    log "WARNING: Input directory $INPUT_DIR is empty, nothing to encrypt"
    exit 0
fi

log "Starting encryption..."

# Run encryption
if ! aws-encryption-cli @encrypt.conf -i "$INPUT_DIR" -r -o "$OUTPUT_DIR"; then
    log "ERROR: Encryption failed"
    exit 1
fi
log "Encryption completed successfully"

# Sync to S3. SSE-KMS is required: the bucket denies PutObject without it.
log "Syncing encrypted files to S3..."
if ! aws s3 sync "$OUTPUT_DIR" "s3://${S3_BUCKET}/encrypted" \
    --sse aws:kms --sse-kms-key-id "${KMS_KEY_ALIAS:-alias/s3_key}"; then
    log "ERROR: S3 sync failed for encrypted files"
    exit 1
fi

# Clean up local encrypted files
log "Cleaning up local encrypted files..."
find "$OUTPUT_DIR" -type f -delete 2>/dev/null || true

log "Encryption workflow completed successfully"
