"""Unit tests for envault.state using moto DynamoDB mocks."""

from __future__ import annotations

import time
from decimal import Decimal
from unittest.mock import patch

import boto3
import pytest
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError, ReadTimeoutError
from moto import mock_aws

from envault.exceptions import MalformedRecordError, StateConflictError
from envault.fileid import ID_SCHEME_HMAC_SHA256, ID_SCHEME_SHA256
from envault.state import (
    DECRYPTED,
    ENCRYPTED,
    FileRecord,
    StateStore,
    item_file_id,
    item_id_scheme,
)

TABLE = "envault-test-state"
REGION = "us-east-1"


def _make_record(**kwargs) -> FileRecord:
    defaults = {
        "file_id": "a" * 64,
        "id_scheme": ID_SCHEME_SHA256,
        "file_name": "test.txt",
        "current_state": ENCRYPTED,
        "s3_key": "encrypted/test.txt.encrypted",
        "kms_key_id": "alias/envault",
        "encryption_context": {"purpose": "backup"},
        "algorithm": "AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384",
        "message_id": "msg-abc123",
        "file_size_bytes": 1024,
        "tags": {"project": "test"},
        "s3_version_id": "v1",
        "encrypted_at": "2026-03-03T10:00:00+00:00",
    }
    defaults.update(kwargs)
    return FileRecord(**defaults)


def _create_table() -> StateStore:
    client = boto3.client("dynamodb", region_name=REGION)
    client.create_table(
        TableName=TABLE,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[
            {"AttributeName": "PK", "AttributeType": "S"},
            {"AttributeName": "SK", "AttributeType": "S"},
            {"AttributeName": "current_state", "AttributeType": "S"},
            {"AttributeName": "encrypted_at", "AttributeType": "S"},
            {"AttributeName": "date", "AttributeType": "S"},
            {"AttributeName": "last_updated", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "PK", "KeyType": "HASH"},
            {"AttributeName": "SK", "KeyType": "RANGE"},
        ],
        GlobalSecondaryIndexes=[
            {
                "IndexName": "state-index",
                "KeySchema": [
                    {"AttributeName": "current_state", "KeyType": "HASH"},
                    {"AttributeName": "encrypted_at", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "ALL"},
            },
            {
                "IndexName": "date-index",
                "KeySchema": [
                    {"AttributeName": "date", "KeyType": "HASH"},
                    {"AttributeName": "last_updated", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "ALL"},
            },
        ],
    )
    return StateStore(table_name=TABLE, region=REGION)


@mock_aws
def test_put_and_get_current_state():
    store = _create_table()
    record = _make_record()
    store.put_current_state(record)

    fetched = store.get_current_state(record.file_id)
    assert fetched is not None
    assert fetched.file_id == record.file_id
    assert fetched.file_name == "test.txt"
    assert fetched.current_state == ENCRYPTED


@mock_aws
def test_get_current_state_not_found_returns_none():
    store = _create_table()
    result = store.get_current_state("nonexistent" * 6)
    assert result is None


@mock_aws
def test_has_current_state_says_whether_a_record_is_stored():
    store = _create_table()
    record = _make_record()
    store.put_current_state(record)
    store.put_event(record, operation="ENCRYPT", correlation_id="c")
    # Present even when the row would not parse: nothing is read but the key.
    boto3.resource("dynamodb", region_name=REGION).Table(TABLE).put_item(
        Item={"PK": "FILE#" + "b" * 64, "SK": "CURRENT", "file_name": ["not", "a", "string"]}
    )

    assert store.has_current_state(record.file_id) is True
    assert store.has_current_state("b" * 64) is True
    assert store.has_current_state("c" * 64) is False


def _put_row(**attributes: object) -> None:
    """Write a CURRENT row as anyone with table access could, bypassing FileRecord."""
    item = _make_record().to_dynamo_item(sk="CURRENT")
    item.update(attributes)
    boto3.resource("dynamodb", region_name=REGION).Table(TABLE).put_item(Item=item)


@pytest.mark.parametrize(
    ("attributes", "problem"),
    [
        ({"file_name": ["a", "list"]}, "file_name is a list, not a string"),
        ({"file_name": 7}, "file_name is a Decimal, not a string"),
        ({"s3_key": None}, "s3_key is null, not a string"),
        ({"algorithm": True}, "algorithm is a bool, not a string"),
        ({"sha256_hash": {"x": "y"}}, "sha256_hash is a dict, not a string"),
        ({"encryption_context": "purpose=backup"}, "encryption_context is not a map of strings"),
        ({"encryption_context": {"purpose": 1}}, "encryption_context is not a map of strings"),
        ({"tags": ["project"]}, "tags is not a map of strings"),
        ({"file_size_bytes": "1024"}, "file_size_bytes is not a whole number of bytes"),
        ({"file_size_bytes": Decimal("1.5")}, "file_size_bytes is not a whole number of bytes"),
        ({"file_size_bytes": -1}, "file_size_bytes is not a whole number of bytes"),
    ],
)
@mock_aws
def test_get_current_state_refuses_a_row_of_the_wrong_shape(
    attributes: dict[str, object], problem: str
) -> None:
    """N2: a row is never coerced into a record; the error names the row and the attribute."""
    store = _create_table()
    _put_row(**attributes)

    with pytest.raises(MalformedRecordError) as exc_info:
        store.get_current_state("a" * 64)

    assert exc_info.value.row_id == "a" * 64
    assert exc_info.value.problems == (problem,)
    message = str(exc_info.value)
    assert message.startswith(f"The record stored under {'a' * 16}... is malformed: {problem}.")
    assert "purpose=backup" not in message and "1.5" not in message  # never the values


def test_malformed_record_error_escapes_the_row_id() -> None:
    error = MalformedRecordError("\x1b]0;PWNED\x07‮abcdefgh", ["file_name is a list"])
    message = str(error)
    assert "\x1b" not in message and "\x07" not in message and "‮" not in message
    assert "\\x1b]0;PWNED\\x07\\u202eabcde..." in message


@mock_aws
def test_listings_skip_malformed_rows_and_report_them(caplog: pytest.LogCaptureFixture) -> None:
    store = _create_table()
    store.put_current_state(_make_record(file_id="b" * 64))
    _put_row(PK="FILE#" + "c" * 64, encryption_context="x")
    reported: list[MalformedRecordError] = []

    by_state = store.list_by_state(ENCRYPTED, on_malformed=reported.append)
    by_name = store.list_by_file_name("test.txt", ENCRYPTED, on_malformed=reported.append)
    with caplog.at_level("WARNING", logger="envault.state"):
        default = store.list_by_state(ENCRYPTED)

    assert [r.file_id for r in by_state] == [r.file_id for r in by_name] == ["b" * 64]
    assert [r.file_id for r in default] == ["b" * 64]
    assert [e.row_id for e in reported] == ["c" * 64, "c" * 64]
    assert "Skipping a malformed record" in caplog.text
    assert "c" * 16 in caplog.text


@mock_aws
def test_rows_written_by_earlier_versions_still_parse() -> None:
    """The first FileRecord also stored decrypted_at and an integer ttl; absent ones default."""
    store = _create_table()
    boto3.resource("dynamodb", region_name=REGION).Table(TABLE).put_item(
        Item={
            "PK": "FILE#" + "d" * 64,
            "SK": "CURRENT",
            "sha256_hash": "d" * 64,
            "file_name": "old.txt",
            "current_state": ENCRYPTED,
            "s3_key": "encrypted/dd/" + "d" * 64 + "/old.txt.encrypted",
            "kms_key_id": "alias/envault",
            "encryption_context": {"purpose": "envault-backup"},
            "algorithm": "AES_256_GCM_HKDF_SHA512_COMMIT_KEY_ECDSA_P384",
            "message_id": "ab" * 32,
            "file_size_bytes": 12,
            "tags": {},
            "encrypted_at": "2025-01-01T00:00:00+00:00",
            "decrypted_at": "",
            "ttl": 0,
        }
    )

    record = store.get_current_state("d" * 64)

    assert record is not None and record.file_size_bytes == 12
    assert record.s3_version_id == "" and record.last_updated == ""


@mock_aws
def test_put_event_appends_to_audit_log():
    store = _create_table()
    record = _make_record()
    store.put_current_state(record)
    store.put_event(record, operation="ENCRYPT", correlation_id="corr-1")
    store.put_event(record, operation="DECRYPT", correlation_id="corr-2")

    events = store.list_events_for_file(record.file_id)
    assert len(events) == 2
    operations = {e["operation"] for e in events}
    assert operations == {"ENCRYPT", "DECRYPT"}


@mock_aws
def test_list_by_state_encrypted():
    store = _create_table()
    r1 = _make_record(
        file_id="b" * 64, current_state=ENCRYPTED, encrypted_at="2026-03-03T10:00:00+00:00"
    )
    r2 = _make_record(
        file_id="c" * 64, current_state=DECRYPTED, encrypted_at="2026-03-03T11:00:00+00:00"
    )
    store.put_current_state(r1)
    store.put_current_state(r2)

    encrypted = store.list_by_state(ENCRYPTED)
    assert len(encrypted) == 1
    assert encrypted[0].file_id == "b" * 64


@mock_aws
def test_put_current_state_upserts():
    store = _create_table()
    record = _make_record()
    store.put_current_state(record)

    fetched = store.get_current_state(record.file_id)
    assert fetched is not None
    original_last_updated = fetched.last_updated

    record.current_state = DECRYPTED
    store.put_current_state(record, expected_last_updated=original_last_updated)

    fetched2 = store.get_current_state(record.file_id)
    assert fetched2 is not None
    assert fetched2.current_state == DECRYPTED


@mock_aws
def test_summary_counts():
    store = _create_table()
    r1 = _make_record(
        file_id="d" * 64, current_state=ENCRYPTED, encrypted_at="2026-03-03T10:00:00+00:00"
    )
    r2 = _make_record(
        file_id="e" * 64, current_state=ENCRYPTED, encrypted_at="2026-03-03T11:00:00+00:00"
    )
    r3 = _make_record(
        file_id="f" * 64, current_state=DECRYPTED, encrypted_at="2026-03-03T12:00:00+00:00"
    )
    store.put_current_state(r1)
    store.put_current_state(r2)
    store.put_current_state(r3)

    summary = store.summary()
    assert summary["total"] == 3
    assert summary["encrypted"] == 2
    assert summary["decrypted"] == 1


@mock_aws
def test_tags_preserved_in_roundtrip():
    store = _create_table()
    tags = {"project": "finance", "owner": "brian", "env": "prod"}
    record = _make_record(tags=tags)
    store.put_current_state(record)

    fetched = store.get_current_state(record.file_id)
    assert fetched is not None
    assert fetched.tags == tags


@mock_aws
def test_s3_version_id_preserved():
    store = _create_table()
    record = _make_record(s3_version_id="abc-version-123")
    store.put_current_state(record)

    fetched = store.get_current_state(record.file_id)
    assert fetched is not None
    assert fetched.s3_version_id == "abc-version-123"


@mock_aws
def test_events_have_ttl():
    store = _create_table()
    record = _make_record()
    store.put_event(record, operation="ENCRYPT", correlation_id="corr", audit_ttl_days=30)

    events = store.list_events_for_file(record.file_id)
    assert len(events) == 1
    ttl = int(events[0].get("ttl", 0))
    assert ttl > int(time.time())
    assert ttl < int(time.time()) + 31 * 86400


@mock_aws
def test_list_by_state_follows_pagination():
    """list_by_state must follow LastEvaluatedKey until exhausted."""
    store = _create_table()

    call_count = 0

    r1_item = {
        "PK": "FILE#" + "a" * 64,
        "SK": "CURRENT",
        "sha256_hash": "a" * 64,
        "file_name": "file1.txt",
        "current_state": "ENCRYPTED",
        "s3_key": "encrypted/aa/file1.txt.encrypted",
        "kms_key_id": "alias/envault",
        "encryption_context": {"purpose": "backup"},
        "algorithm": "AES_256_GCM",
        "message_id": "msg1",
        "file_size_bytes": 100,
        "tags": {},
        "s3_version_id": "v1",
        "encrypted_at": "2026-03-03T10:00:00+00:00",
        "decrypted_at": "",
        "last_updated": "2026-03-03T10:00:00+00:00",
        "ttl": 0,
    }
    r2_item = {
        **r1_item,
        "PK": "FILE#" + "b" * 64,
        "sha256_hash": "b" * 64,
        "file_name": "file2.txt",
    }

    def paged_query(**kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return {
                "Items": [r1_item],
                "LastEvaluatedKey": {"PK": "FILE#" + "a" * 64, "SK": "CURRENT"},
                "Count": 1,
                "ResponseMetadata": {},
            }
        return {"Items": [r2_item], "Count": 1, "ResponseMetadata": {}}

    with patch.object(store._table, "query", side_effect=paged_query):
        records = store.list_by_state("ENCRYPTED")

    assert call_count == 2
    assert len(records) == 2


@mock_aws
def test_list_events_by_date_excludes_current_records():
    """list_events_by_date must return only EVENT records, not CURRENT-state records."""
    store = _create_table()
    record = _make_record()
    # Write a CURRENT record (which also gets 'date' attribute and appears in date-index)
    store.put_current_state(record)
    # Write an event record
    store.put_event(record, operation="ENCRYPT", correlation_id="corr-1")

    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    events = store.list_events_by_date(today)

    # Must not contain the CURRENT state record
    sks = [e.get("SK", "") for e in events]
    assert all(sk.startswith("EVENT#") for sk in sks), f"Found non-EVENT records: {sks}"
    assert len(events) >= 1


@mock_aws
def test_put_current_state_conflict_raises():
    """Updating with wrong expected_last_updated must raise StateConflictError."""
    import pytest

    store = _create_table()
    record = _make_record()
    store.put_current_state(record)

    record.current_state = DECRYPTED
    with pytest.raises(StateConflictError, match="Concurrent modification"):
        store.put_current_state(record, expected_last_updated="1970-01-01T00:00:00+00:00")


@mock_aws
def test_put_current_state_new_record_succeeds():
    """A new record (no expected_last_updated) should succeed when no record exists."""
    store = _create_table()
    record = _make_record()
    store.put_current_state(record)

    fetched = store.get_current_state(record.file_id)
    assert fetched is not None
    assert fetched.current_state == ENCRYPTED


def test_statestore_uses_shared_boto_config():
    """StateStore must create its DynamoDB resource with the shared boto_config."""
    from unittest.mock import patch

    from envault.config import boto_config

    with patch("envault.state.boto3") as mock_boto3:
        StateStore(table_name="test", region="us-east-1")
        mock_boto3.resource.assert_called_once_with(
            "dynamodb", region_name="us-east-1", config=boto_config
        )


@mock_aws
def test_put_current_state_fails_if_already_exists():
    """A new record (no expected_last_updated) must fail if the PK already exists."""
    import pytest

    store = _create_table()
    record = _make_record()
    store.put_current_state(record)

    record2 = _make_record()
    with pytest.raises(StateConflictError, match="Concurrent modification"):
        store.put_current_state(record2)


@mock_aws
def test_put_migrated_record_writes_current_and_event_together():
    store = _create_table()
    record = _make_record()
    store.put_migrated_record(record, correlation_id="migrated-from-output-json")

    fetched = store.get_current_state(record.file_id)
    assert fetched is not None
    events = store.list_events_for_file(record.file_id)
    assert len(events) == 1
    assert events[0]["operation"] == "ENCRYPT"
    assert events[0]["correlation_id"] == "migrated-from-output-json"
    assert "current_state" not in events[0]
    assert events[0]["record_state"] == ENCRYPTED


@mock_aws
def test_put_migrated_record_does_not_overwrite_or_add_a_second_event():
    store = _create_table()
    record = _make_record()
    store.put_migrated_record(record, correlation_id="first")
    with pytest.raises(StateConflictError):
        store.put_migrated_record(record, correlation_id="second")
    events = store.list_events_for_file(record.file_id)
    assert [e["correlation_id"] for e in events] == ["first"]


@mock_aws
def test_put_migrated_record_retries_throttled_transact(
    no_retry_sleep: list[float],
) -> None:
    """W-L11: TransactionCanceledException from a throttled transact is retried."""
    store = _create_table()
    record = _make_record()
    throttled = ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "throttled"},
            "CancellationReasons": [
                {"Code": "ThrottlingError"},
                {"Code": "None"},
            ],
            "ResponseMetadata": {"HTTPStatusCode": 400},
        },
        "TransactWriteItems",
    )
    real = store._table.meta.client.transact_write_items
    calls = {"n": 0}

    def flaky(**kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise throttled
        return real(**kwargs)

    with patch.object(store._table.meta.client, "transact_write_items", side_effect=flaky):
        store.put_migrated_record(record, correlation_id="retry-transact")
    assert calls["n"] == 2
    assert no_retry_sleep == [1]
    fetched = store.get_current_state(record.file_id)
    assert fetched is not None
    events = store.list_events_for_file(record.file_id)
    assert [e["correlation_id"] for e in events] == ["retry-transact"]


@mock_aws
def test_paginate_query_respects_max_items():
    """_paginate_query must stop after max_items even if more results exist."""
    store = _create_table()
    for i in range(5):
        sha = f"{chr(ord('a') + i)}" * 64
        r = _make_record(
            file_id=sha,
            current_state=ENCRYPTED,
            encrypted_at=f"2026-03-03T{10 + i}:00:00+00:00",
        )
        store.put_current_state(r)

    records = store.list_by_state(ENCRYPTED, max_items=3)
    assert len(records) <= 3


@mock_aws
def test_summary_uses_count_query():
    """summary() must return correct counts without loading all records."""
    store = _create_table()
    r1 = _make_record(
        file_id="d" * 64, current_state=ENCRYPTED, encrypted_at="2026-03-03T10:00:00+00:00"
    )
    r2 = _make_record(
        file_id="e" * 64, current_state=DECRYPTED, encrypted_at="2026-03-03T11:00:00+00:00"
    )
    store.put_current_state(r1)
    store.put_current_state(r2)

    summary = store.summary()
    assert summary["total"] == 2
    assert summary["encrypted"] == 1
    assert summary["decrypted"] == 1
    assert summary["last_activity"] != "\u2014"  # Should be a real timestamp


@mock_aws
def test_count_by_state_returns_correct_count():
    """_state_stats must count records without loading item data."""
    store = _create_table()
    for i in range(4):
        sha = f"{chr(ord('a') + i)}" * 64
        r = _make_record(
            file_id=sha,
            current_state=ENCRYPTED,
            encrypted_at=f"2026-03-03T{10 + i}:00:00+00:00",
        )
        store.put_current_state(r)
    r_dec = _make_record(
        file_id="z" * 64, current_state=DECRYPTED, encrypted_at="2026-03-03T15:00:00+00:00"
    )
    store.put_current_state(r_dec)

    assert store._state_stats(ENCRYPTED)[0] == 4
    assert store._state_stats(DECRYPTED)[0] == 1


@mock_aws
def test_list_by_state_max_items_zero_returns_all():
    """list_by_state with max_items=0 (default) must return all records."""
    store = _create_table()
    for i in range(5):
        sha = f"{chr(ord('a') + i)}" * 64
        r = _make_record(
            file_id=sha,
            current_state=ENCRYPTED,
            encrypted_at=f"2026-03-03T{10 + i}:00:00+00:00",
        )
        store.put_current_state(r)

    records = store.list_by_state(ENCRYPTED)
    assert len(records) == 5


@mock_aws
def test_list_by_state_excludes_event_records():
    """list_by_state must only return CURRENT records, not EVENT records from the GSI.

    Bug: both CURRENT and EVENT records have 'current_state' set, so both appear
    in the state-index GSI. list_by_state must filter out EVENT records.
    """
    store = _create_table()
    record = _make_record(
        file_id="a" * 64,
        current_state=ENCRYPTED,
        encrypted_at="2026-03-03T10:00:00+00:00",
    )
    store.put_current_state(record)
    store.put_event(record, operation="ENCRYPT", correlation_id="corr-1")

    # Should return exactly 1 record (the CURRENT), not 2
    results = store.list_by_state(ENCRYPTED)
    assert len(results) == 1, f"Expected 1 record, got {len(results)} — EVENT records leaked"
    assert results[0].file_id == "a" * 64


@mock_aws
def test_count_by_state_excludes_event_records():
    """_state_stats must only count CURRENT records, not EVENT records.

    Same root cause as list_by_state — both record types have current_state,
    so both appear in state-index GSI.
    """
    store = _create_table()
    record = _make_record(
        file_id="a" * 64,
        current_state=ENCRYPTED,
        encrypted_at="2026-03-03T10:00:00+00:00",
    )
    store.put_current_state(record)
    store.put_event(record, operation="ENCRYPT", correlation_id="corr-1")
    store.put_event(record, operation="ENCRYPT", correlation_id="corr-2")

    # Should count 1 (the CURRENT record), not 3
    assert store._state_stats(ENCRYPTED)[0] == 1


@mock_aws
def test_summary_returns_last_activity_timestamp():
    """summary() must return the actual last_updated timestamp, not a hard-coded dash."""
    store = _create_table()
    record = _make_record(
        file_id="a" * 64,
        current_state=ENCRYPTED,
        encrypted_at="2026-03-03T10:00:00+00:00",
    )
    store.put_current_state(record)

    summary = store.summary()
    assert summary["last_activity"] != "\u2014", "last_activity should not be a hard-coded dash"
    # Should be an ISO timestamp string
    assert "T" in summary["last_activity"], (
        f"Expected ISO timestamp, got: {summary['last_activity']}"
    )


@mock_aws
def test_summary_last_activity_pages_past_event_items():
    """Event items share the GSI; last_activity must still find the CURRENT record."""
    store = _create_table()
    record = _make_record(
        file_id="a" * 64,
        current_state=ENCRYPTED,
        encrypted_at="2026-03-03T10:00:00+00:00",
    )
    store.put_current_state(record)
    for i in range(5):
        store.put_event(record, operation="ENCRYPT", correlation_id=f"corr-{i}")

    summary = store.summary()
    assert summary["last_activity"] != "\u2014"
    assert "T" in summary["last_activity"]


@mock_aws
def test_summary_counts_exclude_events():
    """summary() total/encrypted/decrypted counts must not double-count EVENT records."""
    store = _create_table()
    r1 = _make_record(
        file_id="a" * 64,
        current_state=ENCRYPTED,
        encrypted_at="2026-03-03T10:00:00+00:00",
    )
    store.put_current_state(r1)
    store.put_event(r1, operation="ENCRYPT", correlation_id="corr-1")

    r2 = _make_record(
        file_id="b" * 64,
        current_state=DECRYPTED,
        encrypted_at="2026-03-03T11:00:00+00:00",
    )
    store.put_current_state(r2)
    store.put_event(r2, operation="DECRYPT", correlation_id="corr-2")

    summary = store.summary()
    assert summary["total"] == 2, f"Expected 2, got {summary['total']} — events double-counted"
    assert summary["encrypted"] == 1, f"Expected 1, got {summary['encrypted']}"
    assert summary["decrypted"] == 1, f"Expected 1, got {summary['decrypted']}"


@mock_aws
def test_put_event_retry_is_idempotent(no_retry_sleep):
    """Retried put_event calls must produce the same SK (no duplicate events).

    The first write lands but its reply is lost (a read timeout, which the retry
    policy treats as transient); the retry must re-send the identical SK and the
    trail must hold exactly one event.
    """
    store = _create_table()
    record = _make_record()

    sks_seen: list[str] = []
    original_put_item = store._table.put_item

    def tracking_put_item(**kwargs):
        item = kwargs.get("Item", {})
        sk = item.get("SK", "")
        if sk.startswith("EVENT#"):
            sks_seen.append(sk)
        return original_put_item(**kwargs)

    call_count = 0

    def flaky_put_item(**kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            tracking_put_item(**kwargs)
            raise ReadTimeoutError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com")
        return tracking_put_item(**kwargs)

    with patch.object(store._table, "put_item", side_effect=flaky_put_item):
        store.put_event(record, operation="ENCRYPT", correlation_id="corr-idem")

    assert len(sks_seen) == 2, f"expected one retry after the lost reply, saw {sks_seen}"
    assert sks_seen[0] == sks_seen[1], f"Retry used different SK: {sks_seen}"
    assert len(store.list_events_for_file(record.file_id)) == 1


@mock_aws
def test_get_current_state_does_not_retry_missing_table(no_retry_sleep):
    """A missing table is deterministic: one GetItem, no backoff (r02 (c))."""
    store = StateStore(table_name="table-that-does-not-exist", region=REGION)
    calls = 0
    original_get_item = store._table.get_item

    def counting_get_item(**kwargs):
        nonlocal calls
        calls += 1
        return original_get_item(**kwargs)

    with patch.object(store._table, "get_item", side_effect=counting_get_item):
        with pytest.raises(ClientError) as exc_info:
            store.get_current_state("a" * 64)
    assert exc_info.value.response["Error"]["Code"] == "ResourceNotFoundException"
    assert calls == 1
    assert no_retry_sleep == []


@mock_aws
def test_list_by_file_name_returns_matching_records():
    """list_by_file_name returns only CURRENT records with the given file_name."""
    store = _create_table()
    r1 = _make_record(file_id="a" * 64, file_name="secret.env")
    r2 = _make_record(file_id="b" * 64, file_name="secret.env")
    r3 = _make_record(file_id="c" * 64, file_name="other.env")
    store.put_current_state(r1)
    store.put_current_state(r2)
    store.put_current_state(r3)
    store.put_event(r1, operation="ENCRYPT", correlation_id="corr-1")

    results = store.list_by_file_name("secret.env", ENCRYPTED)
    assert len(results) == 2
    names = {r.file_name for r in results}
    assert names == {"secret.env"}


@mock_aws
def test_list_by_file_name_returns_empty_for_no_match():
    """list_by_file_name returns empty list when no files match."""
    store = _create_table()
    r1 = _make_record(file_id="a" * 64, file_name="secret.env")
    store.put_current_state(r1)

    results = store.list_by_file_name("nonexistent.txt", ENCRYPTED)
    assert results == []


@mock_aws
def test_list_by_file_name_sorted_by_encrypted_at_descending():
    """list_by_file_name returns results sorted newest-first by encrypted_at."""
    store = _create_table()
    r_old = _make_record(
        file_id="a" * 64,
        file_name="data.csv",
        encrypted_at="2026-01-01T00:00:00+00:00",
    )
    r_new = _make_record(
        file_id="b" * 64,
        file_name="data.csv",
        encrypted_at="2026-03-04T12:00:00+00:00",
    )
    store.put_current_state(r_old)
    store.put_current_state(r_new)

    results = store.list_by_file_name("data.csv", ENCRYPTED)
    assert len(results) == 2
    assert results[0].encrypted_at >= results[1].encrypted_at


# ---------------------------------------------------------------------------
# Audit trail integrity
# ---------------------------------------------------------------------------


@mock_aws
def test_event_cannot_be_overwritten():
    """C-3: an existing event must not be replaceable at its PK/SK."""
    store = _create_table()
    record = _make_record()
    store.put_event(record, operation="ENCRYPT", correlation_id="corr")

    events = store.list_events_for_file(record.file_id)
    assert len(events) == 1
    original = events[0]

    table = boto3.resource("dynamodb", region_name=REGION).Table(TABLE)
    with pytest.raises(ClientError) as exc:
        table.put_item(
            Item={**original, "operation": "FORGED", "correlation_id": "attacker"},
            ConditionExpression="attribute_not_exists(SK)",
        )
    assert exc.value.response["Error"]["Code"] == "ConditionalCheckFailedException"

    surviving = store.list_events_for_file(record.file_id)
    assert surviving[0]["operation"] == "ENCRYPT"


@mock_aws
def test_put_event_records_principal_arn():
    """Attribution: the trail must say who, not just what."""
    store = _create_table()
    record = _make_record()
    store.put_event(
        record,
        operation="ACCESS",
        correlation_id="corr",
        principal_arn="arn:aws:sts::123456789012:assumed-role/Deploy/session",
    )
    events = store.list_events_for_file(record.file_id)
    assert events[0]["principal_arn"] == "arn:aws:sts::123456789012:assumed-role/Deploy/session"


@mock_aws
def test_put_event_inner_duplicate_write_is_tolerated():
    """The append-only condition must not break tenacity's retry path.

    A retry re-uses the same SK, so the condition fails on the second attempt —
    that means the write already landed, not that the command should error.
    """
    store = _create_table()
    record = _make_record()
    # Same fixed SK both times, as the retry path uses.
    store._put_event_inner(record, "ENCRYPT", "corr", 365, "2026-01-01T00:00:00+00:00", "abcd1234")
    store._put_event_inner(record, "ENCRYPT", "corr", 365, "2026-01-01T00:00:00+00:00", "abcd1234")
    assert len(store.list_events_for_file(record.file_id)) == 1


@mock_aws
def test_retry_exhaustion_reraises_original_exception():
    """Retries must surface the real error, not tenacity's RetryError wrapper.

    Every CLI handler catches ClientError/BotoCoreError. Without reraise=True,
    an exhausted retry raises RetryError instead, slipping past all of them and
    skipping both the error message and the cleanup they perform.
    """
    store = _create_table()
    record = _make_record()
    throttled = ClientError(
        {"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "throttled"}},
        "PutItem",
    )
    with patch.object(store._table, "put_item", side_effect=throttled):
        with pytest.raises(ClientError):
            store.put_event(record, operation="ACCESS", correlation_id="corr")
        with pytest.raises(ClientError):
            store.put_current_state(record)
    with patch.object(store._table, "get_item", side_effect=throttled):
        with pytest.raises(ClientError):
            store.get_current_state(record.file_id)


@mock_aws
def test_events_are_kept_out_of_state_index():
    """Audit events must not land in state-index, or every lookup reads all history."""
    store = _create_table()
    record = _make_record(file_id="a" * 64, current_state=ENCRYPTED)
    store.put_current_state(record)
    for _ in range(3):
        store.put_event(record, operation="DECRYPT", correlation_id="c")

    raw = store._table.query(
        IndexName="state-index",
        KeyConditionExpression=Key("current_state").eq(ENCRYPTED),
    )
    assert raw["Count"] == 1
    event = store.list_events_for_file(record.file_id)[0]
    assert event["record_state"] == ENCRYPTED
    assert "current_state" not in event


@mock_aws
def test_summary_last_activity_survives_legacy_event_rows():
    """Legacy events in state-index sort ahead of CURRENT rows; last_activity must still resolve."""
    store = _create_table()
    record = _make_record(
        file_id="a" * 64, current_state=ENCRYPTED, encrypted_at="2026-01-01T00:00:00+00:00"
    )
    store.put_current_state(record)
    # An event as written by earlier versions: carries current_state and a later encrypted_at.
    legacy = record.to_dynamo_item(sk="EVENT#2026-02-01T00:00:00+00:00#DECRYPT#abcd1234")
    legacy["encrypted_at"] = "2026-02-01T00:00:00+00:00"
    store._table.put_item(Item=legacy)

    summary = store.summary()
    assert summary["encrypted"] == 1
    assert summary["last_activity"] == record.last_updated


# ---------------------------------------------------------------------------
# L1(c): a conditional write whose reply is lost must not report a conflict
# ---------------------------------------------------------------------------


def _lose_first_reply(real_put):
    """put_item that lands every write but loses the reply to the first one."""
    tokens: list[str] = []

    def put(**kwargs):
        tokens.append(kwargs["Item"]["last_updated"])
        result = real_put(**kwargs)
        if len(tokens) == 1:
            raise ReadTimeoutError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com")
        return result

    return put, tokens


@mock_aws
def test_put_current_state_tolerates_lost_reply(no_retry_sleep):
    """r09 R09: our own landed write must not come back as StateConflictError."""
    store = _create_table()
    record = _make_record()
    put, tokens = _lose_first_reply(store._table.put_item)

    with patch.object(store._table, "put_item", side_effect=put):
        store.put_current_state(record)

    assert len(tokens) == 2, "the lost reply must be retried exactly once"
    assert tokens[0] == tokens[1] == record.last_updated, "the CAS token must not change"
    stored = store.get_current_state(record.file_id)
    assert stored is not None
    assert stored.last_updated == record.last_updated


@mock_aws
def test_put_current_state_tolerates_lost_reply_on_update(no_retry_sleep):
    """Same for an optimistic-locking update (expected_last_updated given)."""
    store = _create_table()
    record = _make_record()
    store.put_current_state(record)
    original = record.last_updated
    record.current_state = DECRYPTED
    put, tokens = _lose_first_reply(store._table.put_item)

    with patch.object(store._table, "put_item", side_effect=put):
        store.put_current_state(record, expected_last_updated=original)

    assert tokens[0] == tokens[1] != original
    stored = store.get_current_state(record.file_id)
    assert stored is not None
    assert stored.current_state == DECRYPTED
    assert stored.last_updated == record.last_updated


@mock_aws
def test_put_current_state_lost_reply_then_foreign_write_is_a_conflict(no_retry_sleep):
    """If someone else's write replaced ours before the retry, that is a real conflict."""
    store = _create_table()
    record = _make_record()
    real_put = store._table.put_item
    calls = {"n": 0}

    def put(**kwargs):
        calls["n"] += 1
        result = real_put(**kwargs)
        if calls["n"] == 1:
            # Another writer replaces our landed item, then our reply is lost.
            real_put(Item={**kwargs["Item"], "file_name": "theirs.txt", "last_updated": "other"})
            raise ReadTimeoutError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com")
        return result

    with patch.object(store._table, "put_item", side_effect=put):
        with pytest.raises(StateConflictError, match="Concurrent modification"):
            store.put_current_state(record)
    stored = store.get_current_state(record.file_id)
    assert stored is not None
    assert stored.file_name == "theirs.txt"


# ---------------------------------------------------------------------------
# M3: audit ranges span days
# ---------------------------------------------------------------------------


def _event_on(store: StateStore, record: FileRecord, day: str, hhmm: str, op: str) -> None:
    """Write an event as if it happened on ``day`` at ``hhmm`` UTC."""
    with (
        patch("envault.state._today_str", return_value=day),
        patch("envault.state._now_iso", return_value=f"{day}T{hhmm}:00.000000+00:00"),
    ):
        store.put_event(record, operation=op, correlation_id=f"c-{day}-{hhmm}")


@mock_aws
def test_list_events_between_spans_days():
    """r04: events on 11-01, 11-05 and 11-09 are all inside 11-01..11-30."""
    from datetime import date

    store = _create_table()
    record = _make_record()
    # Written out of order, and two on the same day in reverse time order.
    _event_on(store, record, "2026-11-09", "08:00", "DECRYPT")
    _event_on(store, record, "2026-11-05", "15:00", "ACCESS")
    _event_on(store, record, "2026-11-01", "10:00", "ENCRYPT")
    _event_on(store, record, "2026-11-05", "09:00", "ROTATE_KEY")
    _event_on(store, record, "2026-12-01", "00:00", "ACCESS")  # outside the range

    events = store.list_events_between(date(2026, 11, 1), date(2026, 11, 30))
    assert [e["operation"] for e in events] == ["ENCRYPT", "ROTATE_KEY", "ACCESS", "DECRYPT"]
    assert [e["SK"] for e in events] == sorted(e["SK"] for e in events)

    later = store.list_events_between(date(2026, 11, 2), date(2026, 11, 9))
    assert [e["operation"] for e in later] == ["ROTATE_KEY", "ACCESS", "DECRYPT"]

    one_day = store.list_events_between(date(2026, 11, 5), date(2026, 11, 5))
    assert [e["operation"] for e in one_day] == ["ROTATE_KEY", "ACCESS"]

    assert store.list_events_between(date(2026, 11, 10), date(2026, 11, 30)) == []


@mock_aws
def test_list_events_between_excludes_current_records():
    from datetime import date, datetime, timezone

    store = _create_table()
    record = _make_record()
    store.put_current_state(record)
    store.put_event(record, operation="ENCRYPT", correlation_id="c")
    today = datetime.now(timezone.utc).date()
    events = store.list_events_between(today, today)
    assert len(events) == 1
    assert events[0]["SK"].startswith("EVENT#")
    assert store.list_events_between(date(2000, 1, 1), date(2000, 1, 1)) == []


@mock_aws
def test_list_events_between_queries_each_day_once():
    """One (paginated) date-index query per day, inclusive of both ends."""
    from datetime import date

    store = _create_table()
    days: list[str] = []
    real = store.list_events_by_date

    def spy(date_str: str):
        days.append(date_str)
        return real(date_str)

    with patch.object(store, "list_events_by_date", side_effect=spy):
        store.list_events_between(date(2026, 2, 27), date(2026, 3, 2))
    assert days == ["2026-02-27", "2026-02-28", "2026-03-01", "2026-03-02"]


@mock_aws
def test_list_events_between_validates_its_range():
    from datetime import date, datetime, timezone

    store = _create_table()
    with pytest.raises(ValueError, match="after"):
        store.list_events_between(date(2026, 11, 2), date(2026, 11, 1))
    with pytest.raises(ValueError, match="max_days"):
        store.list_events_between(date(2026, 1, 1), date(2026, 12, 31), max_days=31)
    assert store.list_events_between(date(2026, 1, 1), date(2026, 1, 31), max_days=31) == []
    with pytest.raises(TypeError, match="datetime.date"):
        store.list_events_between(datetime(2026, 11, 1, tzinfo=timezone.utc), date(2026, 11, 2))


# ---------------------------------------------------------------------------
# M6: how a row stores its identifier, by scheme
# ---------------------------------------------------------------------------

KEYED_ID = "ab" * 32
ID_KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"


def _keyed(**kwargs) -> FileRecord:
    return _make_record(
        file_id=KEYED_ID, id_scheme=ID_SCHEME_HMAC_SHA256, id_key_arn=ID_KEY_ARN, **kwargs
    )


def test_keyed_row_stores_its_identifier_and_key_and_no_content_hash():
    item = _keyed().to_dynamo_item(sk="CURRENT")

    assert item["PK"] == f"FILE#{KEYED_ID}"
    assert item["file_id"] == KEYED_ID
    assert item["id_scheme"] == "hmac-sha256-v1"
    assert item["id_key_arn"] == ID_KEY_ARN
    assert "sha256_hash" not in item


def test_legacy_row_keeps_the_layout_older_clients_wrote():
    item = _make_record(file_id="c" * 64).to_dynamo_item(sk="CURRENT")

    assert item["PK"] == "FILE#" + "c" * 64
    assert item["sha256_hash"] == "c" * 64
    assert not {"file_id", "id_scheme", "id_key_arn"} & set(item)


@pytest.mark.parametrize(
    "record",
    [
        _make_record(file_id=KEYED_ID, id_scheme=ID_SCHEME_HMAC_SHA256),  # no key ARN
        _make_record(file_id=KEYED_ID, id_scheme="hmac-sha512-v9"),
        _make_record(file_id=KEYED_ID, id_scheme=""),
    ],
)
def test_rows_in_an_unwritable_scheme_are_refused(record: FileRecord):
    with pytest.raises(ValueError):
        record.to_dynamo_item(sk="CURRENT")


def test_record_requires_an_identifier_scheme():
    with pytest.raises(TypeError, match="id_scheme"):
        FileRecord(  # type: ignore[call-arg]
            file_id=KEYED_ID,
            file_name="x",
            current_state=ENCRYPTED,
            s3_key="k",
            kms_key_id="alias/k",
            encryption_context={},
            algorithm="a",
            message_id="m",
            file_size_bytes=1,
        )


@mock_aws
def test_rows_of_both_layouts_read_back():
    store = _create_table()
    keyed = _keyed(file_name="new.env")
    store.put_current_state(keyed)
    # A row exactly as envault wrote it before keyed identifiers.
    legacy_item = _make_record(file_id="d" * 64, file_name="old.env").to_dynamo_item("CURRENT")
    del legacy_item["s3_key_scheme"]
    boto3.resource("dynamodb", region_name=REGION).Table(TABLE).put_item(Item=legacy_item)

    new = store.get_current_state(KEYED_ID)
    old = store.get_current_state("d" * 64)

    assert new is not None and old is not None
    assert (new.file_id, new.id_scheme, new.id_key_arn) == (
        KEYED_ID,
        ID_SCHEME_HMAC_SHA256,
        ID_KEY_ARN,
    )
    assert (old.file_id, old.id_scheme, old.id_key_arn) == ("d" * 64, ID_SCHEME_SHA256, "")
    assert {r.file_name for r in store.list_by_state(ENCRYPTED)} == {"new.env", "old.env"}


@mock_aws
def test_a_row_of_an_unknown_scheme_is_never_read_as_legacy():
    store = _create_table()
    item = _keyed().to_dynamo_item("CURRENT")
    item.update(id_scheme="hmac-sha512-v9", sha256_hash="e" * 64)
    boto3.resource("dynamodb", region_name=REGION).Table(TABLE).put_item(Item=item)

    record = store.get_current_state(KEYED_ID)

    assert record is not None
    assert record.id_scheme == "hmac-sha512-v9"
    assert record.file_id == KEYED_ID  # never the stray sha256_hash


@mock_aws
def test_events_carry_the_identifier_of_their_scheme():
    store = _create_table()
    store.put_event(_keyed(), operation="ENCRYPT", correlation_id="c")
    store.put_event(_make_record(file_id="f" * 64), operation="ENCRYPT", correlation_id="c")

    [keyed_event] = store.list_events_for_file(KEYED_ID)
    [legacy_event] = store.list_events_for_file("f" * 64)

    assert "sha256_hash" not in keyed_event
    assert item_file_id(keyed_event) == KEYED_ID
    assert item_id_scheme(keyed_event) == ID_SCHEME_HMAC_SHA256
    assert keyed_event["id_key_arn"] == ID_KEY_ARN
    assert item_file_id(legacy_event) == "f" * 64
    assert item_id_scheme(legacy_event) == ID_SCHEME_SHA256


@mock_aws
def test_state_logs_name_the_file_id(caplog: pytest.LogCaptureFixture):
    import logging

    store = _create_table()
    with caplog.at_level(logging.DEBUG, logger="envault.state"):
        record = _keyed()
        store.put_current_state(record)
        store.put_event(record, operation="ENCRYPT", correlation_id="c")

    extras = [
        vars(r) for r in caplog.records if r.getMessage() in ("put_current_state", "put_event")
    ]
    assert len(extras) == 2
    for extra in extras:
        assert extra["file_id"] == KEYED_ID[:16]
        assert "sha256" not in extra
