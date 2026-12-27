# Reading an NC25OL observer export

**Draft format, not a released interface.** `nc25ol-observer-export/v2` lets a
reader verify a *separate public projection* of a Ledger instance. The exporter
emits v2 only; the reader also verifies exports in the earlier format
`nc25ol-observer-export/v1`, under unchanged v1 rules. Both formats contain
exactly the four observer fields allowed by the current full observer profile
(`channel`, `message_code`, `event_time`, `subject_ref`). A profile that allows
fewer observer fields refuses the export with `OBSERVER_EXPORT_FIELDS`. The
proposed export-only message code `EXECUTION_COMMITTED` distinguishes a
committed execution from a permit without adding a fifth field, and v2 adds
governance records on the export-only channel `GOVERNANCE`. Publishing those
codes is a format decision; the existing observer response remains unchanged.

The export records permit authorizations as `EXECUTION_AUTHORIZED`, committed
executions as `EXECUTION_COMMITTED`, and refusals by the existing public codes
`EXECUTION_DENIED` and `HUMAN_REVIEW_REQUIRED`. Format v2 also records every
grant revocation and every declaration supersession. Records follow the chain
order of their source ledger events, and each carries one of these pairs of
`channel` and `message_code`; the reader refuses any other pair, and a v1 export
with a v2 pair, with `RECORD_DECISION_INVALID`. The pairs are these.

| `channel` | `message_code` | Source ledger event | `subject_ref` | v1 | v2 |
|---|---|---|---|---|---|
| `OUTPUT` | `EXECUTION_AUTHORIZED` | `PERMIT_ISSUED` | `intent_id` | yes | yes |
| `OUTPUT` | `EXECUTION_COMMITTED` | `EXECUTION_RECORDED` with outcome `COMMITTED` | `intent_id` | yes | yes |
| `REFUSAL` | `EXECUTION_DENIED` | `INTENT_NON_EXECUTABLE` with disposition `REFUSAL` | `intent_id` | yes | yes |
| `REFUSAL` | `HUMAN_REVIEW_REQUIRED` | `INTENT_NON_EXECUTABLE` with disposition `MANUAL_REVIEW` | `intent_id` | yes | yes |
| `GOVERNANCE` | `AUTHORITY_REVOKED` | `AUTHORITY_REVOKED` | the revoked `grant_id` | no | yes |
| `GOVERNANCE` | `DECLARATION_SUPERSEDED` | `DECLARATION_SUPERSEDED` | the superseded `declaration_id` | no | yes |

Only a `COMMITTED` source execution becomes `EXECUTION_COMMITTED`. The reader
reports these counts, with refusals counted by those two public codes; neither
the export nor the reader gives a refusal reason. A v2 result also reports
`revoked_grants` and `superseded_declarations`, the numbers of
`AUTHORITY_REVOKED` and `DECLARATION_SUPERSEDED` records, and carries both keys
even when they are zero. A v1 result has neither key, because v1 projects no governance
event, and a zero would claim an absence that format cannot show. The export does
not display intent bodies, evidence, receipt seeds, original ledger event hashes,
or signing secrets.

A governance record states that the grant or the declaration named by its
`subject_ref` was revoked or superseded, at the position of that event in the
private ledger chain. Its `event_time` is the time the engine recorded the event,
not the `revoked_at` time that the revocation message declares, and it carries no
actor, reason code or evidence reference. The engine appends no event when a
revoked grant is revoked again, so a grant appears in at most one
`AUTHORITY_REVOKED` record. The exporter projects every ledger event of type
`DECLARATION_SUPERSEDED` the same way, with the superseded `declaration_id` as
`subject_ref`; an engine that does not record declaration supersession produces
no such record. A governance record neither authorizes, refuses nor commits an
intent, and it changes none of the other counts. A permit signing-key revocation
appends no ledger event, so neither format projects it. A refused execution
report is a ledger event, `EXECUTION_REPORT_REFUSED`, and neither format
projects it either, so it leaves the export as it was before it.

Each exported event has a zero-based **projection index**, a previous projected
hash, a public record, and its own hash. Hashes are uppercase SHA-256 of UTF-8
JSON with sorted keys, no whitespace, literal Unicode and no NaN. The first
previous hash is 64 zeroes. Both formats hash records the same way. The signed
statement is canonical JSON of the object below.

```text
{"format": ..., "head": {"event_count": ..., "head_hash": ...},
 "public_key": {"algorithm": ..., "key_id": ..., "raw_base64": ...,
 "fingerprint_sha256": ...}}
```

The format is part of that statement, so an
export relabelled as the other format fails its signature
(`HEAD_SIGNATURE_INVALID`). The detached Ed25519 envelope carries version
`1`, algorithm `Ed25519`, key ID and base64 signature. The fingerprint is
uppercase SHA-256 of the 32 raw public-key bytes.

The trusted-side exporter is `build_observer_export` in
`sdk/python/nc25_universal_ledger.py`. Under the engine lock, it reads the
guarded `observer_projection` and source event classes, derives each expected
four-field projection from the source event, and refuses an equal-length
reorder or substitution with `OBSERVER_EXPORT_PROJECTION_MISMATCH`. Both sides of
that comparison are computed from the same events under the same lock by two
copies of one mapping, so the check guards only against those two copies of the
code diverging (or a subclass overriding `observer_projection`); it is not a
tamper check. A governance record has no counterpart in `observer_projection`,
whose closed public message codes remain the operator and observer vocabulary,
so the comparison covers exactly the records that have one, in order, as before
v2; the governance records come from the same verified events under the same
lock. Reordered or altered private events fail the chain verification
first (`LEDGER_CHAIN_FAILURE`), and a holder of the event key who re-chains a
rewritten history is not detected by either check. The exporter replaces
only the committed execution's message code and adds the governance records,
then builds and signs the projected chain. The original
engine chain hashes **full private payloads**, so its hashes cannot be copied
into the public projection. This draft exporter requires explicit architect
scope and an Ed25519 signer; it is not an HTTP endpoint. The existing observer
response is unchanged.

The reader is `sdk/python/nc25ol_reader.py`. It imports neither the engine nor
its secrets. To verify a saved JSON export, pin the expected fingerprint from
an independently authenticated operator channel and run this command.

```text
python sdk/python/nc25ol_reader.py observer-export.json --expect-fingerprint <64-hex-fingerprint>
```

Exit 0 prints verified public counts; exit 2 prints a stable refusal code. An
export whose format is neither v1 nor v2 is refused with `FORMAT_UNSUPPORTED`.

After the chain and signature verify, the reader also refuses a signed export in
which an `EXECUTION_COMMITTED` record has no earlier `EXECUTION_AUTHORIZED`
record with the same `subject_ref` (`RECORD_COMMIT_WITHOUT_AUTHORIZATION`). The
exporter always projects the permit issue before its committed execution, so
every export it produces satisfies this; the check is a necessary condition, and
a key holder who rewrites the projection consistently passes it. Governance
records take no part in this check, since their `subject_ref` names a grant or a
declaration, not an intent, even where the identifiers happen to be equal.

`subject_ref` is the connector-chosen `intent_id` in every decision record
(channels `OUTPUT` and `REFUSAL`). It is published in every such record, and one
`intent_id` may occur more than once, because the engine does not require intent
identifiers to be unique across idempotency keys. In a v2 governance record,
`subject_ref` is the revoked `grant_id` or the superseded `declaration_id`, so a
v2 export makes grant identifiers public, together with the number of revoked
grants and the time and chain position of each revocation. The registry
minimization rule applies to the export as well, so an `intent_id`, a `grant_id`
or a `declaration_id` must not carry personal data, customer or payee
identifiers, or anything else the deployment would not publish, and a deployment
that places several subjects behind one connector publishes all of their
dispositions, and the revocations of all of their grants, through one export.

## Comparing an export with an earlier one

The exporter rebuilds the projected chain from genesis every time and neither
format has pagination, so the export of an honestly appended ledger extends every
earlier export of the same key and format. Its first events, as many as the
earlier export's `event_count`, are the earlier events, and its chain passes
through the earlier head. A reader who keeps
an earlier export can check this with the command below.

```text
python sdk/python/nc25ol_reader.py observer-export.json --expect-fingerprint <64-hex-fingerprint> --previous earlier-export.json
```

The Python function is `verify_extension(previous, current,
expected_fingerprint=...)`. Both exports must verify under the pinned key and
carry the same format. A v1 export compared with a v2 export, in either order, is
refused with `EXTENSION_FORMAT_MISMATCH`, because once the ledger holds a grant
revocation or a supersession, which only v2 records, the two formats chain different
record sequences, so a comparison across them could not tell a format change from a
fork. A retained v1 export can therefore be compared
only with later v1 exports, which the current exporter no longer produces; a
reader moving to v2 retains a v2 export as the new reference, and a rollback
before that export is not visible against it. A later export with fewer events is
refused with `EXTENSION_SHORTER_THAN_PREVIOUS`, and one whose chain does not pass
through the earlier head with `EXTENSION_FORKS_PREVIOUS`.

A retained export is therefore an independent record against which a rolled
back or forked private ledger becomes visible, including a genuine older
snapshot restored before a cold start, which the engine cannot detect in
demonstration mode, and which working mode refuses unless both stores are rolled
back or a holder of the state MAC key stores the older bundle as a pending update
(README, Boundary of the claim). The protection is partial. It covers only projected
events. In v2 these include grant revocations, so a cold-start rollback that removes
only an `AUTHORITY_REVOKED` event, and so re-enables the revoked grant, is visible
against any retained v2 export that contains the revocation, as
`EXTENSION_SHORTER_THAN_PREVIOUS` while the rolled-back ledger has fewer projected
events and as `EXTENSION_FORKS_PREVIOUS` once it has as many. Between v1 exports
the same rollback stays invisible, because v1 projects no revocation. Grants,
activation, event key rotations, failed or aborted executions and refused execution
reports are projected by neither format, so a rollback that removes only such events
is not visible here. A permit signing-key
revocation appends no ledger event at all, so neither format can show it, and a
cold-start rollback that loses only a signing-key revocation stays invisible to
this comparison. Its window is bounded by the permit lifetime, because
the active key cannot be revoked, so every permit signed under a revoked key was
issued before the revocation and expires at most one permit lifetime after it,
and the engine caps that lifetime at 900 seconds (`permit_ttl_seconds`, default
300). The comparison also requires that someone kept the earlier export and that
the operator kept the same key.
The command-line interface requires the fingerprint. The Python
`verify_export` function also permits an unpinned call for format diagnostics;
that result has `signature_valid: true` but `verified: false`. It proves only
possession of the *included* public key, not the operator's identity. A pinned,
signed export proves post-export integrity of the
projected events up to its declared head. It does **not** prove completeness
against the private ledger, that omitted event types never happened, that
the operator published every eligible event, or that a named organization
controls the key. The signed statement of either format also contains no
connector, profile or declaration identifier, so a shared operator key does not
identify which Ledger instance produced the projection, and a
`DECLARATION_SUPERSEDED` record names the superseded declaration, not the
instance. Instance attribution requires an
independently authenticated mapping from this export to its source instance.
Such claims require external evidence and key binding. The statement carries no
time either. An export does not prove when it was made or that it is the latest,
two exports of one key and format can be ordered only by `event_count` and the
extension check above, and neither format has a validity period or revocation for
the export key; a compromised key must be withdrawn through the same authenticated
channel that published its fingerprint.

The five required causal rejection examples use the different codes below.

| Change to an otherwise valid export | First refusal code |
|---|---|
| Change one public record without updating its hash | `EVENT_HASH_MISMATCH` |
| Remove one event | `EVENT_COUNT_MISMATCH` |
| Reorder two events | `EVENT_ORDER_INVALID` |
| Replace with a valid export signed by a different key while retaining the expected pin | `KEY_UNEXPECTED` |
| Attach a valid signature of a different head | `HEAD_SIGNATURE_INVALID` |

Reader input is bounded to 32 MiB and 100,000 projected events in either format;
governance records count toward the event bound. The exporter
uses the same bounds and refuses `OBSERVER_EXPORT_EVENT_LIMIT` or
`OBSERVER_EXPORT_BYTE_LIMIT` before returning an export that exceeds them.
Save the returned object with the canonical serializer so file size agrees
with the producer check.

```python
from pathlib import Path
from nc25_universal_ledger import canonical_json
Path("observer-export.json").write_bytes(canonical_json(export))
```

The byte bound applies to those canonical UTF-8 bytes; adding whitespace or
other formatting can make an otherwise accepted object exceed the file limit.
Duplicate JSON keys are rejected. The bounds describe a standalone full
projection export, not the capacity of a live Ledger database. A history beyond
the export limits requires a separately specified export or archive mechanism;
neither format provides pagination. The current tests are in
`tests/test_reader.py`.
