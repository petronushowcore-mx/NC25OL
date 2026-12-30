# Independent state witness

## Scope and trust boundary

Working mode is the constructor default. It requires an existing protected state
store and a pinned `WitnessClient`. The connector's complete declaration states
and revision lineage are committed together. Missing, empty or stale local state
is an error; runtime cannot create a new identity or reset the witness.

The witness must live outside the ledger operator's storage and rollback rights.
Its database, signing key, enrolment authority and backups are trusted. Moving
both databases back together defeats this design. A second file under the same
account is not independent protection. The reference HTTP test on loopback proves
protocol behavior, not physical separation or production deployment.

Code, configured connector identity, witness endpoint, trust keys and state HMAC
key are trusted runtime configuration. This mechanism does not sandbox arbitrary
Python code or prevent an administrator from choosing demonstration mode. A
production launcher must supply working mode and forbid that configuration change.
The witness commits bytes; it does not judge admissibility or authenticate the
meaning of evidence. Existing evidence resolvers, execution authorization and
OTCS idempotence remain necessary.

## Provisioning and service

Install the locked package dependencies. Provision separate raw 32-byte Ed25519
private seeds for the witness and client through the deployment's key-custody
process. Keep private files readable only by their service identity. Public keys
are the corresponding raw 32-byte Ed25519 public keys; key IDs are pinned with them.
Do not place private keys in the package, repository, request or ledger record.
The reference supports file keys; KMS/HSM integration is a separate adapter.

On the independent witness host, create its database once, enrol the connector's
client key and start the service with these three commands.

```text
python -B tools/state_witness_service.py --database /srv/witness/state.sqlite --key-file /srv/witness/server.key --key-id witness-1 init
python -B tools/state_witness_service.py --database /srv/witness/state.sqlite --key-file /srv/witness/server.key --key-id witness-1 enrol --connector CONNECTOR_ID --client-key-id client-1 --client-public /srv/witness/client.pub
python -B tools/state_witness_service.py --database /srv/witness/state.sqlite --key-file /srv/witness/server.key --key-id witness-1 serve --port 8081
```

`init` refuses an existing path. `enrol` refuses an existing connector; it is an
administrative command, absent from the HTTP API. `serve` refuses a missing database
and binds only 127.0.0.1. Terminate HTTPS at a controlled reverse proxy forwarding
`POST /state` to that loopback port. Restrict access to authorized clients; both
requests and responses additionally carry Ed25519 signatures. Never restore an
older witness database as ordinary recovery. Its monotonic history is the trust
anchor. This reference has no witness reset or key-rotation protocol, so plan custody,
retention, disaster recovery and migration separately before production use.

On the ledger host, construct the pinned client. All paths and identity values
below are deployment configuration, not values learned from a response.

```python
from pathlib import Path
from nc25_universal_ledger import Ed25519DetachedSigner, UniversalConnectionLedger
from nc25_state_witness import WitnessClient, ProtectedStateStore

client = WitnessClient(
    'https://witness.example.org/state', connector_id,
    Ed25519DetachedSigner.from_private_bytes('client-1', Path(client_key_path).read_bytes()),
    Ed25519DetachedSigner.from_public_bytes('witness-1', Path(witness_public_path).read_bytes()),
)
# Explicit provisioning only, once, after administrative enrolment:
ProtectedStateStore.create(state_path, state_hmac_key, client)
# Ordinary startup never calls create():
engine = UniversalConnectionLedger(
    profile, declaration, state_hmac_key, state_path=state_path,
    state_witness=client, clock=trusted_clock,
)
```

The local file contains all declaration snapshots for one connector and its lineage.
Every successor uses the same file, identity and witness. Do not pass the older
separate `lineage=` argument in working mode. Migration from a demonstration store
requires a reviewed import; automatic conversion would assert history the witness
has never seen and is intentionally absent.

`ProtectedStateStore.create` refuses a path that exists with
`PROTECTED_STATE_UNAVAILABLE` and leaves it as it is. A creation that fails takes its
own file away, so it can be repeated. One whose process was killed can leave a file
that no engine opens. While the witness still stands at its first head, sequence 0,
that leftover and its `-journal` file may be deleted and the creation repeated. Past
that head a creation is refused with `WITNESS_ALREADY_STARTED`.

## Commit and recovery

Each public engine operation verifies the authenticated local bundle against a
fresh signed witness head. A write records a durable pending bundle locally, then
advances the independent sequence and digest with compare-and-swap. The response
binds a fresh nonce and the entire request. Exact retries must match the original
operation ID, previous head and proposed digest. An identical digest from another
operation is not a receipt for this operation.

Only after confirmation is the local pending bundle promoted. A crash before or
after the remote commit recovers that exact pending operation or refuses; it never
silently starts a new lineage. A lost local pending bundle after remote commitment
requires recovery from a matching copy. The witness stores commitments, not backups
of ledger content. Restore a current authenticated local copy against the existing
witness. If none exists, stop and investigate; resetting the witness is not recovery.

A witness that cannot be reached, and one whose answer breaks off, comes too late or
cannot be parsed, is the `IntegrityViolation` `WITNESS_UNAVAILABLE`. An answer of
another form than the protocol's is `WITNESS_RESPONSE`. Neither is a refusal by
policy, and no result is issued until verification succeeds. The change may already
lie in the local store as the pending operation. The next call that reaches the
witness completes it, so a call that ended this way may still take effect. Read the
record or repeat the identical request to learn its outcome.

A call that the contract refuses keeps what the refusal itself records, for example the
invalidation of a permit and its `EXECUTION_REPORT_REFUSED` event. If the call had
already changed the lineage, what was refused is the event that belongs to that change,
by its signer for example. Then nothing of the call stays, neither the change nor the
event, and the same call can be made again. On a store that an earlier version wrote, the
first call that can write also puts the lineage record into the form of this version. That
moves the head once, even if the call itself is refused and changes nothing else.

One process at a time holds the local store, for its whole call and the exchanges
with the witness in it, apart from a moment after it has stored the pending operation.
Another process waits up to 30 seconds for the store and is then refused with
`PROTECTED_STATE_UNAVAILABLE`. That code also stands for a missing file and a disk that
fails, and it says nothing about the content. A file that is no database, and content
that is not this connector's authenticated state, is `PROTECTED_STATE_INTEGRITY`. A
read call of the engine, `ledger_head()` for example, holds the store and answers with
these codes as a write does. The attributes of an engine, `status` and `ledger` among
them, show what its last call left and ask no store.

A call that changes the state exchanges four signed answers with the witness, and six
when it first completes a pending operation. Each answer has the whole of the client's
`timeout`, ten seconds by default, in which it must arrive with its headers. The
connection to the witness and its TLS handshake count into that time. The addresses of
its name share it, so one that does not answer leaves time for the next. The system's
lookup of the name counts into it too, but the client cannot end a lookup that hangs. Slow
answers can therefore add up to more than the 30 seconds another process waits, at the
default timeout too. A process that this wait refuses at the start of its call has
changed nothing. A call can also lose the store after its pending operation is stored,
and its change may then still take effect, as described above.

If an OTCS append already succeeded, the bridge retains its
`DOWNSTREAM_COMMITTED` outbox record and retries ledger finalization; it does not
repeat the downstream effect. This depends on the downstream idempotence contract
and on keeping the outbox durable. It does not turn two systems into one transaction.

## Demonstrations and checks

Existing synthetic examples explicitly use `runtime_mode='demonstration'`. That
mode retains the earlier in-memory or SQLite behavior and optional standalone
`DeclarationLineage`. It has no independent cold-rollback protection and must not
be presented as working-mode deployment. `loopback_development=True` on the client
allows HTTP only to a loopback hostname for tests; normal clients require HTTPS.

```text
python -B tests/test_state_witness.py
python -O -B tests/test_state_witness.py
python -B tests/test_state_witness_mutations.py
python -B tests/run_acceptance.py
```

The scenarios cover fresh signatures, rollback across restart, terminal facts
without an event, a refused execution report kept with the invalidation it
records, concurrent copies, pending recovery, revision carry and OTCS
finalization. The mutation suite changes the model code in isolated copies and
first requires the same copied scenario to pass unchanged, then requires its
named contract assertion to fail under the mutation. Import, fixture, setup,
teardown, unexpected-exception and timeout failures do not count as detection.
The harness also runs controls against those classifications. These checks do not
certify the deployment's identity administration, storage isolation or backups.

## Guarantee and evidence boundaries

| Property | Required assumptions | Executable scenario / negative control | Remaining limit |
| --- | --- | --- | --- |
| Reject local ledger rollback | Trusted code, keys and connector identity; the state MAC key is not usable by anyone who can write the local store (a holder can commit an older bundle as a new pending update); witness history cannot be rolled back with local state | Cold/warm rollback and non-event revocation tests; remove the current-head comparison | Independent administration is not established by loopback tests |
| Attribute a matching target to its operation | Independent operation-ID registry and authenticated CAS | Two durable intents with equal target bytes; bypass the operation replay check | Digest equality alone is not an operation receipt |
| Reject an obsolete exact replay receipt | Fresh authenticated read after replay | Advance the witness between the first read and replay return; remove the second head check | Does not grant a lease preventing later advancement |
| Recover an interrupted local commit | Exact authenticated pending bundle remains available | Failure before/after witness advancement; remove durable intent persistence | Loss of the last matching local copy requires stopping and recovery from a matching backup |
| Avoid repeated external effects | Durable outbox and downstream idempotence with receipt binding | Bridge lost-response and witness-failure scenarios | A witness commitment does not authenticate all outbox fields or provide downstream idempotence |

For the full acceptance command, each direct step records its actual interpreter,
optimization setting, start/end times, exit code and separate stdout/stderr files.
`ACCEPTANCE_PROGRESS` names a journal outside the package; steps begin as `NOT_RUN`
and become `RUNNING` before launch. An abrupt process kill may leave the last known
state `RUNNING`; that is not a passing result or a live-process guarantee. With
`--json-output`, the output is also updated during the run and receives `PASS`
only after every step and the final binding succeed. An optional `--step-timeout`
sets a per-step time limit. Runtime records cover the direct steps, not all of their
descendants (an isolated child may ignore inherited Python options).