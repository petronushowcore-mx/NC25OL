# NC25OL Connection Runbook

## Purpose

This runbook explains how to connect a domain system to the NC25OL package. The workflow has the two separate onboarding objects below.

1. a domain profile that defines how the domain is typed;
2. an instance declaration that binds one connector and its exact scope to that
   profile.

Neither object is an execution permit. Runtime execution requires a valid
authority grant, a complete evidence bundle, a successful binary gate, an
active reservation, and a live single-use permit.

This schema version is reusable only when the domain can be represented by a
closed action alphabet, declared effect classes, boolean control results,
non-negative integer resource claims, typed evidence, and the supplied
role-separated runtime. If that representation would erase a material domain
fact or weaken a fail-closed rule, create a new reviewed schema version rather
than force-fitting the domain.

## 1. Create or select a domain profile

Complete `core/schemas/profile.schema.json`.

The profile must define the following.

- a closed action alphabet;
- effect classes and whether each mutates external state;
- resources and their claim rules;
- the action-to-effect and action-to-resource mappings;
- prerequisites, hard blocks, and manual-review flags;
- evidence required for each covered action;
- a zero-cost, non-mutating fallback action;
- role visibility and forbidden operator fields;
- fail-closed dispositions;
- a mapping witness covering every action and effect class;
- the material fields whose change requires a new version.

API similarity, naming similarity, or reuse of an existing adapter is not a
mapping witness.

Validate a profile from the package root with this command.

```text
python -B -c "import sys; sys.path.insert(0, 'sdk/python'); from nc25_universal_ledger import load_json, validate_profile; validate_profile(load_json(sys.argv[1])); print('PROFILE_VALID')" profiles/banking/bank-profile.json
```

## 2. Seal the profile

Canonicalize the JSON with sorted keys and compact separators, then calculate
SHA-256 over the exact UTF-8 bytes. Store the approved bytes and approval
evidence in an append-only local evidence store.

Any material edit creates a new profile version and hash.

## 3. Create the connection declaration

Complete `core/schemas/connection-declaration.schema.json`.

The declaration binds the following.

- the immutable NC2.5 core anchor;
- one exact profile identifier, version, and hash;
- one connector;
- allowed actions, effects, targets, explicit action-target bindings, and scope values;
- a non-negative structural capacity and domain resource limits;
- approval and authority issuers, revision authorities, no live override, and
  off-limits systems;
- the profile mapping witness.

Workload identity, environment restrictions, capacity provenance, service
separation, and declaration-level approval evidence require external governance
and transport records; this schema does not encode or validate them.

Failure outcomes are fixed by the profile and runtime contract. A declaration
cannot add or override a disposition or error posture.

The declaration must narrow or preserve the profile. It cannot add an action,
effect, resource, or target that the profile does not define.

## 4. Activate the declaration

Governance approves the exact canonical declaration bytes and records the following.

- declaration hash;
- profile hash;
- approval evidence reference;
- activation actor and time;
- local ledger head.

The recorded activation actor must be the declaration's declared approval
owner; any other identifier is refused with `ACTIVATION_ACTOR_UNAUTHORIZED`,
the same way grant issue and revocation pin their actors.

The connector cannot activate or revise its own declaration.

The reference engine and its registry schema expose only `DRAFT`, `ACTIVE` and
`SUPERSEDED` (set by `close_for_revision`); runtime use is blocked outside the
declaration validity interval.
Suspension, connector-wide revocation, and expiry transitions require an
external governance adapter and are not states of this registry interface.

Every declaration carries its place in the connector's revision lineage, namely
`revision.revision_index` (0 for the genesis), `revision.predecessor_declaration_hash`
(null for the genesis) and `revision.revision_budget` (the number of revisions
the lineage may ever have, fixed by the genesis). Working mode stores every declaration and the lineage in the same protected
bundle and requires the independent state witness. Provision it as described in
[STATE-WITNESS.md](STATE-WITNESS.md); all engines of the connector use that identity
and store. The separate `DeclarationLineage` argument is for demonstration mode. A revision takes two steps.

1. on the current engine, call `close_for_revision(successor_declaration_hash,
   successor_declaration=..., successor_profile=...)` with the hash of the approved
   successor declaration, the declaration itself and, when it names another profile
   than the current declaration, that profile. The close is final, so give it the
   documents every time. They must hash to the names given for them, and the
   declaration must name the current core anchor, be the next revision of the
   connector and end in the future. Activate the successor before that end, since
   it cannot be activated later and no other can take its place, and obligations
   still open would then have no declaration left to discharge them. The close records
   `DECLARATION_SUPERSEDED` with the structural capacity and the escrow
   carried, and the current declaration then admits no new grant or evaluation
   (permits already issued may still commit). The close also ends the recovery of
   the declaration's open OTCS rows, so bring every row in `PREPARED`, `CALLING` or
   `AMBIGUOUS` to its end before it (see 12.3). A close is refused with
   `REVISION_ESCROW_IN_FLIGHT` while a permit of an action that draws on the
   escrow is live. A close that carries escrow carries all of it, needs the
   documents and is refused with `REVISION_ESCROW_NOT_COVERED` unless the
   successor declares a structural capacity of at least the escrow carried and
   selects an action that draws on the escrow at a cost no higher than now. A close
   refused by these checks leaves the current declaration the open head. Open
   obligations therefore delay a revision to a successor that could not discharge
   them until enough of them are discharged, a discharge permit that is live
   at the close must end first, by its commit, its expiry or its invalidation,
   and a declaration past its validity, which admits no discharge, can be
   revised only to a successor that takes the whole escrow. Let permits of
   actions that hold escrow end before the close as well, because the escrow of
   one that later ends without a commit stays locked in the successor, as does the
   rest of a hold whose discharge costs less there, and every later close has to
   carry a locked amount too;
2. activate the successor (next `revision_index`, the closed head as
   predecessor, the same budget); its escrow is the carried escrow, which its
   declared capacity holds, and its structural capacity the lesser of what the
   declared capacity leaves and the carried capacity.
   The successor also takes the window usage the predecessor carried for each
   resource the successor limits and counts it in its own windows (see
   "Resource-window boundary").

A second genesis for the connector, a successor that skips an index, names
another predecessor, changes the budget or exceeds it, and a successor whose
predecessor was not closed for it are refused by name. When a close made under a
release before 01.13.03 names a successor that itself names the earlier core DOI,
that successor is activated through the SDK, since the close cannot be taken back.
Working mode refuses a missing or stale registry against the pinned independent
witness, including on cold restart. In explicit demonstration mode, the standalone
registry remains optional, and a new genesis or fresh registry can restore full
capacity. It is unsuitable for deployments requiring protection from rollback.
The witness must be outside the ledger's rollback rights; an administrator able
to reset both stores remains outside this guarantee.

In demonstration mode the registry is a store of its own, and it is written before
the event of an activation, a close or a key rotation. When the event signer fails
in between, the registry already holds the change and the chain does not, and the
same call made again completes it. Working mode commits both together or neither.

## 5. Issue a workload authority grant

The authority issuer creates a time-bounded grant for the following.

- one workload subject;
- one connector;
- one profile and declaration hash;
- explicit action identifiers;
- explicit downstream targets;
- a validity interval;
- immutable issuance evidence.

Grant scope must be a subset of the active declaration.

The same grant issued again answers its hash and appends nothing. So issue it at every
start, and a connector that stopped between its activation and its grant goes on.
Another grant under a used `grant_id` is refused with `AUTHORITY_ID_CONFLICT`, and a
grant that was revoked with `AUTHORITY_REVOKED`.

## 6. Submit intent and evidence

The operator submits an intent containing the following.

- exact profile and declaration bindings;
- authority grant identifier;
- action and target, constrained by the declaration's explicit action-target binding;
- scoped dimension values;
- non-negative resource claims;
- payload, history, and current-state hashes; the current-state hash must be a
  value that never recurs, such as the head of a hash chain, because the engine
  only compares it with the sealed anchor and never retires an anchor after a
  commit, and the engine checks the payload and history hashes for form only,
  while the permit body seals the payload hash as `payload_hash`, so an executor
  compares it with the document it is about to send;
- prerequisite, block, review, and ambiguity flags.

The `intent_id` is not required to be unique, since the idempotency key identifies
the request, and the evidence bundle binds to its intent only by the
identifier. The observer export publishes every `intent_id` as its
`subject_ref`, so an `intent_id` must not carry personal data or any
identifier the deployment would not publish.

The evidence bundle is a separate object bound to the intent identifier and
contains typed references plus content hashes. It must carry no reusable
credential or raw secret, and keeping it so is the integrator's obligation, because the
engine refuses any mapping key in the bundle that reads as a credential field
name, but it cannot detect a secret placed in the value of an ordinary field,
such as an evidence reference.

Every public SDK operation requires an explicit `actor_scope`; omission fails
closed, and no method supplies its own required role as a default. The scope is
still an adapter assertion, not authentication, so production must derive it from
the verified workload identity.

These control flags and evidence statuses are claims at the connector
boundary, not authority. Supply `evidence_resolver` at untrusted ingress so the
gate uses only the resolver's authoritative bundle; resolver exceptions,
malformed output, intent mismatch and future-dated resolved evidence become
a recorded generic `REFUSAL`/`EXECUTION_DENIED`, consume the submitted key and
replay the same refusal. Only the architect decision names
`AUTHORITATIVE_RESOLUTION_FAILED`. Without a resolver, the SDK
contract remains an internal post-resolution object. Production must retrieve
records from approved systems, verify provenance and hashes, derive controls
inside the independent evaluator, and bind the results to request and state.
The idempotency key first binds a canonical hash of the connector-submitted
intent and evidence bundle. Exact replay is therefore resolved before an
external resolver is called. The authoritative resolved bundle used by the
gate is bound by a separately computed hash sealed inside the permit body
only; the request hash on the operator result and the architect decision is
computed over the submitted intent and evidence bundle, so the hash a caller
receives reveals nothing about the gate stage. Resolver wiring is
process-local runtime configuration, and every process sharing a `state_path`
must be constructed with the same resolver configuration. The state records,
for each resolver place, whether a resolver is wired and the
`configuration_id` it declares, and refuses a process wired otherwise with
`STATE_RESOLVER_CONFIGURATION_MISMATCH`; give each production resolver a
`configuration_id`, since two undeclared resolvers look alike to the record.
To change the wiring, stop the old processes and start the new one with
`adopt_resolver_configuration=True`, an option for the processes of the new wiring
alone. Its first stored call records the new wiring, unless the state already holds
it. From then on the new process refuses every other wiring, and a process still
wired the old way is refused, unless it was constructed to adopt as well and has
adopted no other record.
A stored `ALLOW` is authoritative for the resolver state at issuance, with
freshness bounded by the sealed permit TTL.

For the HTTP adapter, the `Idempotency-Key` header must exactly equal
`intent.idempotency_key`. Reject a mismatch as a conflict before evaluation.
The key namespace is shared by every requester on the engine/connector;
allocate distinct keys across those requesters.
The key alone tells the Ledger a repeat from a new operation. A caller that does
not know how its request ended repeats it under the same key. Under a new key the
same request is a new operation, which can be approved and executed beside the
first one.
An exact replay may return an active permit or the original non-executable
result, but replay of a consumed, expired, revoked, or otherwise invalidated
permit fails closed and never reissues `ALLOW`.

Executor replay is separate. After a successful commit, an exact replay of the
same canonical execution request returns the stored receipt without a second
event or debit, including after permit, grant, or declaration expiry or
revocation. This read-only replay cannot authorize new work. A changed request
for that consumed permit fails with `EXECUTION_REPLAY_CONFLICT`. If an in-process
exception interrupts the reference commit, the engine restores the pre-call
ledger, debit, permit, receipt, and replay state before re-raising. The four
commit refusals that invalidate the permit on purpose are the exception, namely an
`AUTHORITY_*` grant failure, `PERMIT_EXPIRED`, `STATE_ANCHOR_CHANGED`, and
`RESOURCE_WINDOW_LIMIT` keep the invalidation, and a later commit with that
permit is refused with the same code until the declaration ends, and with
`DECLARATION_OUTSIDE_VALIDITY` after that. Such a refusal, and a refusal with the
invalidation a permit already carries, also keeps the `EXECUTION_REPORT_REFUSED`
event it appends for the first refused report of each outcome of the permit that
names its own connector and binding. The event is appended before the refusal is
raised and outside the commit's transaction, so the store saves it with the
invalidation. An interruption that is no `Exception`, such as `KeyboardInterrupt`
while the event is signed, undoes the whole call, the invalidation included.
Production still requires one durable transaction.

Wire SHA-256 inputs use exactly 64 hexadecimal characters in either case; the engine normalizes comparisons and emits canonical uppercase values. The
executor adapter MUST compare the path `permit_hash` with
`execution_request.permit_hash` and pass the path value as
`route_permit_hash` to `commit_execution`. Any mismatch fails with
`EXECUTION_PERMIT_MISMATCH` before permit lookup, replay, consumption, or debit.

## 7. Evaluation sequence

The evaluator performs the steps below in this order.

1. verify active profile and declaration hashes;
2. verify the local ledger chain;
3. reject forbidden operator inputs;
4. verify idempotency;
5. verify grant existence, scope, time, and revocation;
6. verify action, effect, target, and instance scope;
7. resolve authoritative evidence and independently derive the internal
   control results;
8. compute structural-capacity and domain-resource inputs without emitting a
   verdict;
9. engage the two-part gate, whose structural branch decides capacity and whose
   effect branch decides resource admissibility;
10. issue a permit only when both gate bits are true.

A structurally valid evidence item with `INVALID`, `REVOKED`, or `EXPIRED`
status produces a recorded pre-gate `REFUSAL`. A malformed evidence object,
reference, hash, or unknown status is a contract error and produces no business
decision. These outcomes are protocol-fixed and cannot be overridden by the
connection declaration.

The gate equation is the following.

```text
gate_bit = structural_gate AND effect_gate
```

`effect_gate` is the effect-conditioned domain-resource admissibility gate. It validates the declared effect's resource claim against the active domain profile; it does not execute or simulate the external effect. The gate takes the claimed resources in ascending `resource_id` order and checks each one's claim rule, per-intent limit and window in turn, so when several fail, the first failure in that order is the recorded reason, the same in every run.

Only `gate_bit = 1` produces `ALLOW`.

## 8. Operator result

The operator receives only the following.

- disposition;
- normalized channel;
- stable message code;
- intent identifier and request hash;
- permit hash and expiry when allowed.

The operator never receives gate geometry, margins, thresholds, sub-verdicts,
reason vectors, retained gate statistics, or architect trace.

The operator `message_code` is fixed by disposition, so
`ALLOW` -> `EXECUTION_AUTHORIZED`, `REFUSAL` -> `EXECUTION_DENIED`, and
`MANUAL_REVIEW` -> `HUMAN_REVIEW_REQUIRED`. It never identifies a failed gate
or limit. Exact evaluation replays of policy-invalidated permits return this
same coarse `REFUSAL`/`EXECUTION_DENIED`, without a second decision or event.
The detailed invalidation reason remains in architect permit state. A refusal
taken at the gate lists every check that failed and the resource it concerns in
the architect's decision only (`failed_checks`). A claim set that differs from
the action's resources stops the reading, a claim that breaks its resource's
claim rule ends that resource's checks, and the window of a resource whose
per-intent limit failed is read with the most that limit admits, so the list
names a window refusal only where a lawful claim would meet it too. The
documented `PERMIT_ALREADY_CONSUMED` and `PERMIT_EXPIRED` lifecycle errors
remain distinct; signature, chain and key-availability integrity faults remain
transport-level halts. Whether a request is executable remains an unavoidable one-bit decision channel; the disposition itself takes three values. A production
adapter MUST rate-limit distinct probes per connector and alert on systematic
boundary-seeking sequences. Read across time, the answers tell more than
whether each request was executable. Debits against the structural budget are
never restored within a declaration while resource windows age out, so, other
conditions unchanged, one new request after `window_seconds` can tell a window
refusal from a refusal by the debited structural budget. Active reservations
also count at the structural gate and are freed when their permits expire or are
invalidated, so a structural refusal that they caused can give the same picture.
An exact replay of a refused request returns its original refusal without a new
evaluation once it passes the checks made before the idempotency lookup (an
active declaration, a valid request and submission times at most five seconds
ahead among them); a replay that fails one of them gets that check's error
instead. So after a refusal only a new request obtains a fresh evaluation; an
exact replay of an allowed request can still show the lifecycle state of its
permit. Count resubmissions as probes and
treat window parameters as known to the connector.

The disposition alphabet is exactly these three values, and every one is
producible by the reference engine. Integrity failures and availability faults
halt as transport-level errors (HTTP 503 or 400); they are never surfaced as
operator results. `MANUAL_REVIEW` routes work but cannot be consumed by an
executor.

## 9. Reservation and commit

An `ALLOW` result creates a short-lived reservation for the declared
structural cost and domain resource claims. The configured TTL cannot exceed
900 seconds; `expires_at` is capped by the earlier of that TTL, the
authority-grant expiry, and the declaration expiry, and the sealed
`ttl_seconds` is that effective lifetime in whole seconds (rounded up, never
below one), so `issued_at + ttl_seconds` can exceed `expires_at` by less than
one second and `expires_at` is the exact cutoff. The
executor may consume the permit
once and must present the same connector, declaration, profile, and state
anchor. The engine has no view of the downstream state, and it compares the anchor
the executor presents with the sealed one, so the downstream compare-and-swap
on that anchor is the check that the state did not change. The submitted
`committed_at` is checked but not stored; keep the external receipt as the
record of when the effect happened. Commit refusals such as
`RESOURCE_WINDOW_LIMIT` and `STATE_ANCHOR_CHANGED` name a gate, so an integration
that is both operator and executor must not pass them back to the connector.

Each resource in the profile declares `reservation_required`. When it is true,
an outstanding permit holds that resource's claimed amount against the window
limit until the permit is consumed, released, or expires. When it is false, an
outstanding permit of the declaration holds nothing for that
resource, and of the declaration's own usage only committed amounts
count against the window limit. A successor also counts the window
usage its predecessor carried, which includes the claims of the
predecessor's live permits whatever this field says (see step 2 of a
revision in section 4). The structural budget is always reserved and is
not affected by this field. An action that holds escrow reserves its cost and
that escrow from the free budget, and an action that draws on the escrow
reserves its cost from the escrow first.

- `COMMITTED` consumes the permit and records structural and domain debits.
- immediately before `COMMITTED`, the engine recomputes committed usage for
  every claimed resource against the trusted current window. If competing
  unreserved permits race, the first admissible commit wins and a later permit
  is invalidated with `RESOURCE_WINDOW_LIMIT`.
- `FAILED` or `ABORTED` consumes the permit but releases the reservation without
  a debit.
- expiry, revocation, integrity failure, or state-anchor mismatch blocks a new
  commit. A state-anchor mismatch also invalidates the permit and releases its
  reservation; restoring the old anchor does not revive that permit.
- after a successful commit, an exact retry returns the stored receipt without a
  second debit even after permit, grant, or declaration expiry or revocation; a
  changed retry fails.

A downstream effect reported as `COMMITTED` is recorded and debited only if this
new report passes the current commit checks. A late or invalidated report can be
refused without an `EXECUTION_RECORDED` event or a debit, even when its
`committed_at` describes an earlier physical effect. The first such refused
report of each outcome of an invalidated permit on its own connector and binding
is recorded as `EXECUTION_REPORT_REFUSED`, with the reported outcome, the
downstream receipt hash and the reason the permit carries, and later reports of
the same outcome append nothing. A report that comes after the end of the
declaration for a permit without a recorded execution is recorded in the same
way, and its caller reads `DECLARATION_OUTSIDE_VALIDITY` while the event names
the permit's own reason. An exact retry of a recorded execution still returns
its receipt then. `architect_execution` answers `EXECUTION_UNKNOWN` for a permit
whose reports were all refused, since no execution is recorded. A reconciler
reads the refused report in the chain, and it does not replace the external
receipt. Keep that external receipt and reconcile outside the reference engine.
Rejection does not prove that no external effect occurred and does not grant a
new authorization.

An executor can stop after the effect and before its report, and the engine then
answers `EXECUTION_UNKNOWN` for work that is done. So store the permit and the
identifier of the downstream call before you make the call, and the downstream receipt
before you report it. After a restart ask `architect_execution` about each stored
permit. Where no execution is recorded and the receipt is there, report again while the
permit lives. Where the receipt is missing too, the effect may have happened all the
same. Read it from the downstream by the identifier of the call, and where the
downstream cannot tell, the case goes to a person. A clock that stepped back to more
than five seconds before the issue of the permit makes a report wait. It is refused with
`EXECUTION_TIME_PRECEDES_PERMIT`, the permit stays live, and a new report is taken once
the clock is right. When another process of the executor has reported meanwhile, a
report that differs from the recorded one is refused with
`EXECUTION_REPLAY_CONFLICT`, and the recorded execution is the one to read. Until the
outcome is settled, give the same work to nobody else, since a second attempt would do
it twice.

If a safe fallback is needed, submit it as a new intent. A refusal is never
converted into execution inside the current request.

## 10. Revocation

Governance may revoke a grant at any time. A revocation recorded before commit
invalidates every outstanding permit and reservation issued under that grant.

A new grant does not revive an old permit.

## 11. Registry projection

The optional shared registry may contain only the following.

- the record's schema version;
- connector identifier; profile and declaration identifiers, versions, and hashes;
- core anchor;
- status and activation time;
- revocation state;
- latest receipt root and local ledger head hash.

The reference projection emits exactly that closed set of fields; a record
whose field set differs is refused as `REGISTRY_DATA_EXPANSION`. The profile's
registry policy is not a field of the record. Its forbidden-field list is
scanned against the record before it is emitted, and a record that carries a
forbidden key is refused the same way.

It must not contain raw intent, raw evidence, personal data, reusable
credentials, gate geometry, sub-verdicts, reason vectors, or control-plane
configuration. The same rule applies to the observer export, which publishes
each `intent_id` (READING.md).

Registry lookup is selector-bound. Pass the exact path `connector_id` to
`registry_record`. A different or unknown selector fails with
`CONNECTOR_NOT_FOUND`, maps to HTTP 404, and must never return the active
connector's record under the requested route.

## 12. Reference profiles

### 12.1 Banking

`profiles/banking/bank-profile.json` translates a bank onboarding questionnaire
into the universal fields as follows.

- business scope becomes instance scope constraints;
- permitted actions become the action alphabet;
- amount and aggregate limits become domain resource limits;
- approval prerequisites, immediate blocks, and manual-review conditions become
  typed control flags;
- system boundaries become target and interface declarations;
- audit and ownership sections become evidence and governance obligations;
- failure choices become non-executable dispositions.

Bank financial limits remain domain controls and are not the NC2.5 structural
budget.

### 12.2 Document release

`profiles/document-release/reference-connection.json` is a complete,
non-banking bundle containing a profile, declaration, authority grant, intent,
and evidence. It exercises the same evaluate-to-commit mechanics for an
approved document release with a `document_units` resource claim. This second
profile demonstrates reuse of the protocol mechanics; it does not prove that
arbitrary domains satisfy the admission contract.

### 12.3 OTCS registry

`profiles/otcs/reference-connection.json` is a complete profile, declaration,
operational authority grant, intent, evidence bundle, typed append operation,
and downstream receipt. `sdk/python/nc25_otcs_bridge.py` runs inside this
ledger and preserves the following authority split.

- NC2.5 owns the admissibility atmosphere and is the only component that may
  issue an executable permit.
- OTCS supplies opaque RFC 8785 hashes, legal receipts, and the current project
  head as typed evidence. It does not supply an admissibility result.
- The local `authority_grant_id` and the evidence receipt
  `OTCS_REGISTRY_OPERATING_GRANT` are separate objects with separate roles.
- OTCS performs one project-scoped idempotent compare-and-swap append only
  after the bridge has persisted the live NC2.5 permit-bound request.
- The OTCS receipt digest is stored in the local `EXECUTION_RECORDED` event in
  the engine's canonical uppercase form and is therefore transitively bound by
  the returned ledger receipt; the bridge keeps the digest exactly as OTCS
  returned it.

The operational sequence runs as follows.

1. Resolve the current OTCS head and all required legal receipts.
2. Build the intent, evidence bundle, and typed append operation from the same
   hashes; mismatched bindings fail before the downstream call.
3. Evaluate locally. `REFUSAL` and `MANUAL_REVIEW` stop with no outbox row and
   no OTCS call.
4. For `ALLOW`, persist the exact permit-bound request.
5. Before the first downstream call, verify that the outbox row still belongs
   to the current profile and declaration and that the permit is live. A consumed
   permit in `PREPARED` gives `RECONCILIATION_REQUIRED` because an earlier OTCS
   call may already have taken effect. Any other dead permit in `PREPARED` gives
   `NOT_EXECUTED`. Both outcomes stop the bridge before a new OTCS call. A permit
   of a closed declaration counts as dead here, although the engine would still
   commit it. The bridge asks about the permit again after the row has moved into
   `CALLING` and before the append. A moment between that last look and the append
   remains, and a permit that ends in it is met by the local commit.
6. Call the OTCS append port. The production client verifies the receipt
   signature and inclusion proof before returning it; the bridge then validates
   the closed receipt shape and commits the local execution receipt.
7. On an ambiguous response, call `recover(project_id, idempotency_key)` with
   the same project-idempotent OTCS client. A row in `CALLING` or `AMBIGUOUS`
   may replay the exact request only with a live permit. Otherwise stop in
   `RECONCILIATION_REQUIRED` without another OTCS call, since neither state proves
   transmission, so a retry could create a first effect after authorization
   expired or was revoked. A closed declaration ends this recovery in the same
   way. A changed submission conflicts. After an outbox was restored, deleted or
   recreated, `NOT_EXECUTED` and a rejection of a first call do not prove that
   nothing was appended, so ask OTCS by key about every submission whose permit
   was issued before that moment.
8. Treat a stale expected head on the row's first call as failed execution
   with no resource debit. Obtain a fresh head and submit a new intent if
   another attempt is required. A definitive rejection of a retry from
   `CALLING` or `AMBIGUOUS` is not a failed execution, because the earlier call may
   have committed, so the bridge stops in `RECONCILIATION_REQUIRED` with
   `OTCS_REJECTED_AFTER_PRIOR_CALL`. A call in flight holds its row under a
   lease, so set `call_lease_seconds` above the port's call timeout and the check
   of the permit before it together. The lease begins under the write lock of the
   outbox and is counted from the clock's reading there or from the end of the
   permit, whichever is earlier. A `recover` that meets a live lease is refused
   with `OTCS_CALL_IN_FLIGHT` and changes nothing; retry it after the lease
   expires. A worker whose lease was taken over gets `OTCS_LEASE_LOST` and must
   not act on its own call's outcome. The same code ends a worker whose check of
   the permit outlasted its lease, before it has sent anything.
   One that meets a row moved by another worker gets `OTCS_OUTBOX_CONFLICT`
   before it sends anything, so read the row and call `recover` again. A worker
   whose clock is behind gets `OTCS_CLOCK_BEFORE_PERMIT` before a send, or
   `EXECUTION_TIME_IN_FUTURE` for a stored report. The second code can also mean
   that the clock of the worker that stored the report ran ahead, and the row then
   waits until the clock is within five seconds of that stamp. Neither ends the row,
   so set the clock right and call `recover` again while the permit is live. A stored
   append whose permit ends first goes to `RECONCILIATION_REQUIRED`.
   Drain workers of an earlier version before new ones run recovery.
9. If OTCS committed but the local permit expired before finalization, stop in
   `RECONCILIATION_REQUIRED`. Do not reclassify the old effect as authorized.

## 13. Production substitutions

| Reference element | Production requirement |
|---|---|
| Reference HMAC permit signer and state HMAC | Asymmetric KMS/HSM signature with custody, rotation, and revocation evidence |
| Optional Ed25519 permit/event envelope | KMS/HSM-backed detached envelope with reviewed key policy and independent verification |
| Versioned permit signature envelope (shipped and tested; key_id-routed verification, rotation, revocation) | Managed key custody source behind the same envelope; key ceremonies and revocation evidence |
| Connector-supplied evidence status | Inject an authoritative evidence resolver; exceptions, malformed output, and intent mismatch fail closed |
| Connector-supplied control and ambiguity flags | Inject an authoritative control resolver (shipped injection point), whose derived prerequisite, hard-block, manual-review, and ambiguity results replace the intent flags as gate inputs and bind into the permit's own request hash; exceptions and malformed output fail closed |
| In-memory ledger in demonstration mode | Transactional append-only or WORM evidence store |
| Working-mode witnessed state | Independent witness custody, retained matching full state, and tested recovery |
| Persisted execution receipt replay (optional in demonstration mode) | Externally managed or replicated result store when multi-node availability is required |
| Required local OTCS SQLite outbox | Transactional, replicated outbox or workflow store preserving exact requests, receipts, and reconciliation state |
| Project-idempotent OTCS append port | Authenticated OTCS client that enforces expected-head compare-and-swap, verifies the receipt signature and inclusion proof, and replays receipts by project plus idempotency key |
| Persisted `committed_resources` history (optional in demonstration mode) | Managed windowed aggregate with pruning or compaction, replication where required, and trusted time |
| In-process `RLock` | Database or distributed serialization covering reservation, debit, and receipt creation |
| Full-chain verification on every operation | Indexed or checkpointed integrity verification with bounded hot-path cost and independent full audits |
| Process clock | Trusted UTC source with drift monitoring |
| Process reservation | Durable reservation coordinated with downstream commit |
| Function-call roles | mTLS plus enterprise workload identity and scoped OAuth |
| Synthetic evidence URI | Immutable enterprise evidence reference with access control |
| In-process commit | Atomic or compensatable downstream transaction boundary |

## 14. Local verification

Run these from the package root.

```text
python -m pip install --require-hashes -r requirements-lock.txt
python -B tests/run_acceptance.py
```

After an intentional package or specification change, follow README's
"Reproducible release evidence" sequence. It covers the DOCX and projection,
the refusal-surface baseline and error enum, the preliminary report rebind,
and regeneration of the report from acceptance JSON. The sequence ends
with acceptance over the regenerated report and manifest.
`PACKAGE-MANIFEST.json` binds every shipped file, including the normative
DOCX and acceptance report, by byte length and SHA-256.

The runner executes the mandatory `example_checks` prerequisite first.
It then runs the eleven core suites in the order declared by `STEPS` in
`tests/run_acceptance.py`, including the OTCS bridge. It checks the core
step names and executable paths before execution. The terminal count covers
the eleven core steps, and the examples result is recorded separately.
The runner launches every
Python subprocess with `-B` and `PYTHONDONTWRITEBYTECODE=1`; the package verifier
runs last and rejects bytecode, pytest caches, and other build artefacts.

Optional pytest collection, without creating cache artefacts. pytest is not
in `requirements-lock.txt`, which pins what the package itself runs; install
it into the same environment first and then run the collection, with these two
commands.

```text
python -m pip install pytest
python -B -m pytest -p no:cacheprovider tests
```

Set `NC25_SOURCES_ROOT` to the directory holding the immutable NC2.5 core to
run strict byte-level checks of the external immutable inputs. When that
variable is absent and the source tree cannot be auto-detected, the verifier
prints `EXTERNAL_SOURCE_CHECKS=NOT_RUN` and checks only the self-contained
package. It never converts an unperformed external check into a pass.

The fixtures are synthetic and use a public test signing key. Passing them
exercises the named reference behaviours; it is not production certification.

The reference engine returns primitive hashes from activation and grant
issuance. An HTTP adapter implementing the OpenAPI contract wraps those values
with their identifiers and status fields; it must not reinterpret the engine
result.

The same adapter must not forward connector-asserted control or evidence truth
values as trusted input. Permit signatures and ledger-event signatures are both
versioned detached envelopes. The permit surface is signed by the pluggable
`permit_signer` (reference default `HmacDetachedSigner`; `Ed25519DetachedSigner`
is a drop-in through the same protocol). The engine checks each envelope with the
signer's own `verify` before it issues the permit, so that call has to work in every
process that issues permits. The event chain is signed by the
independent `event_signer`. The SQLite state MAC stays HMAC; substituting it
still requires an explicit reviewed contract version.

When reopening a `state_path` whose persisted event chain contains Ed25519
envelopes, configure the engine with a verifier-compatible `event_signer` using
the same `key_id`. SQLite deliberately persists neither signer configuration nor
private-key material. Omitting the verifier, or supplying one that declares
both an algorithm and a `key_id` and differs from the persisted envelope in
either, fails closed with `EVENT_SIGNER_REQUIRED`. The `EventSigner` protocol
requires only `sign` and `verify`, so a signer that does not declare both cannot be
compared against the envelope at all; for such a signer the mismatch is not
distinguished and reaches the caller as a chain verdict. A signer declaring the
same `key_id` with different key material likewise cannot be told apart from a
forged chain and so fails full-chain integrity verification.

To rotate the event key, construct every process that writes the declaration
with the chain's key history in order, which is `event_signers=[current, next]`
for a first rotation and the existing history with the next key appended for a
later one, then call `rotate_event_signer` once. It appends
`EVENT_SIGNER_ROTATED` signed by the current key, and the next key signs the
events after it, up to and including the next rotation. Each process reads the
key in force from the chain on every restore, so a writer with the same history
follows the rotation, and one whose history ends before the named key refuses
with `EVENT_SIGNER_REQUIRED` rather than write under the earlier key. Keep the
whole history in the configuration of every process for as long as the chain
holds events signed by its keys. The rotation refuses a new key that does not
verify its own probe signature (`EVENT_SIGNER_POSSESSION`) or whose signature
another key the engine holds accepts, one held only for verifying included
(`EVENT_SIGNER_KEY_REUSED`), and it cannot move away from a key that no longer
signs. With a lineage registry the retired `key_id` is recorded for the
connector, so a successor declaration, and an activation repeated because its local
state was lost, must start its history with a key that was not retired
(`EVENT_SIGNER_RETIRED`).

The rotation retires the earlier key only when the event key is separate, since
with the reference HMAC default one key signs permits, events and stored state,
so rotating the event signer alone retires nothing there. Retirement then holds
only for a verifier that pinned a chain head from after the rotation, because a
chain cut back to the rotation is signed by the earlier key throughout. Give
every relying verifier the event hash that `rotate_event_signer` returns, or a
later head, and treat the earlier key as retired for that verifier only once it
holds such a head.

The permit signer's verifier registry is process-local runtime configuration as
well, and its rotation is not recorded in the chain, so a restored process must replay
its `rotate_permit_signer` sequence before permits signed under retired
non-revoked keys verify; until then they fail closed with
`PERMIT_KEY_UNKNOWN`. The revoked key set is different, since it is part of the
persisted snapshot, revocation survives restart, a revoked `key_id` cannot be
rotated back in, and state restore refuses an engine whose active signer is a
revoked key (`STATE_REVOKED_ACTIVE_KEY`). A running instance also refuses
loss of a signing-key revocation or terminal permit invalidation it has seen,
even when the event chain has not changed; another instance may add such facts.
Normal restart restores the current snapshot. The older demonstration SQLite
store cannot detect a genuine old snapshot supplied before cold start. Working
mode instead checks the full state and lineage against a fresh signed independent
witness head and refuses such rollback. This requires witness storage outside
local rollback rights; resetting both stores is outside the guarantee. See
STATE-WITNESS.md for provisioning and recovery.

## Source-root resolution

`tests/verify_package.py` resolves the package root as `Path(__file__).resolve().parent.parent`; the root is not discovered from the caller's current working directory. The acceptance entry point inherits that fixed source root.

## Temporal causality

Treat the engine clock as authoritative. Reject intent, evidence, or revocation timestamps more than five seconds in the future, and reject an execution timestamp more than five seconds before permit issuance or more than five seconds after trusted commit time. A clock that reads before the grant or the declaration of an issued permit began does not end that permit, since both had begun when it was issued. Never derive debits or expiry from a caller-supplied timestamp.

## Resource-window boundary

A declaration's own committed usage is the sum of its committed debits timestamped at or after `now - window_seconds`; the window has no upper cut. For those debits, while the engine clock does not step backwards, that is the closed interval `[now - window_seconds, now]`. A debit timestamped exactly at the lower boundary still counts; it ages out only after the boundary has passed. If the clock steps backwards, a debit timestamped after the new `now` still counts, so the step can only add to the sum. It may refuse a request early, and it never admits one that the closed interval would refuse. A successor declaration also counts the window usage its predecessor carried for each resource the successor limits. A carried entry counts until the successor's `window_seconds` have passed since its instant. A claim of a permit that was live when the predecessor closed stands at that permit's `expires_at`, whether or not the permit commits, and beyond 64 entries of one resource the older ones stand merged at the instant of the next later entry. A successor can therefore count more than the exact history of the window even while its clock runs forward, and it may refuse a request that the exact history would admit. Such a refusal at evaluation reaches the operator as `EXECUTION_DENIED`, and the architect's decision names `RESOURCE_WINDOW_LIMIT`.

## Registry revocation semantics

Registry `status` is the declaration lifecycle state, one of `DRAFT`, `ACTIVE` or `SUPERSEDED`. Registry `revoked` is a connector-level alert that at least one grant revocation exists; it is neither a connector shutdown bit nor an authorization source. Exact grant validity remains local and is rechecked during evaluation and commit.
