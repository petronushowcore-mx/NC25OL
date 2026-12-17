# Changelog

All notable changes to this package are recorded here. Every version binds an
exact set of file hashes in `PACKAGE-MANIFEST.json`.

From 01.09.01 a version has three groups with leading zeros, `LL.MM.PP`.
`LL` is Ledger's coverage edition, `MM` is the Spectrum minor line used by the
recorded local example, and `PP` is this Ledger package's revision. Each entry
names the exact Spectrum release used by that example. The first two releases
happened to share `MM.PP` with Spectrum; a Ledger-only revision can advance
`PP` without implying that a new Spectrum release exists. A ready edition does
not mean that every later Spectrum layer is covered. The file name of the specification
document and its running header carry only the first two groups (`v01.09`);
the README title and every other version field carry all three.

Versions up to 0.0.11 are pre-release; in them the second digit is not used,
and each entry is a patch.

## 01.13.02

Paired with Spectrum `v00.13.02` for the recorded source-release example.
Its exact Spectrum revision is `7c1be4c3645c9e3d07da9a310b6b3fad0cce283f`.

- Add a local task-handoff profile and example. It exercises capsule transfer,
  return and escalation through the Ledger SDK with synthetic delivery.
- The SDK's `architect_permit_verification` takes an optional keyword
  argument `state_anchor_hash`. With an anchor other than `None`, after the
  permit lookup and the seal checks, the method checks the declaration and raises
  `ContractViolation` when it is not active, is superseded or is outside its
  validity, for a consumed permit too. The
  commit differs on two points: a commit for a consumed permit is answered
  before any declaration check, with its stored receipt for the saved request
  and `EXECUTION_REPLAY_CONFLICT` for another, and
  a superseded declaration does not by itself refuse the commit of a permit
  issued before the supersession. When the declaration passes, the method
  returns `verified` as false with the reason for a consumed or invalidated
  permit, an inactive reservation, an invalid authority grant, an expired
  permit, an observation more than five seconds before the permit's issue
  time, or a different or malformed state anchor. Without it, or with `None`,
  the answer is as before. The task-handoff example asks it before each send,
  the first send of a handoff included.
- In the SDK's request identity, the keys of a map keyed by data - scope
  dimensions, resource names, flag names - are no longer read as field names:
  a scope value keeps its case even under a dimension spelled like a declared
  hash field, so two requests that differ only there conflict under one
  idempotency key instead of replaying each other. The inventory of these maps
  is compared against the schemas like the hash fields. The state now carries
  version `2.1.0` and lists the idempotency keys recorded under the earlier
  rule. A `2.0.0` state, written under that rule, still loads, and all its keys
  are listed. On a listed key, a request with a SHA-256 under a hash-named key
  below such a map meets `IDEMPOTENCY_CONFLICT`, never the stored decision: the
  earlier rule folded that value's case, so its record cannot tell such requests
  apart. Any other request on a listed key, and every request on a key recorded
  since, compares as before: an exact retry is not refused as a conflict and
  meets the usual retry rules. A `2.1.0` state does not load in an SDK before
  this release, which accepts only `2.0.0`.
- Recover a lost handoff evaluation reply in the same live instance. Resume
  reads the original decision and stages a delivery only under its issued
  permit. A failed lookup blocks new handoffs of that task until resume can
  confirm the outcome; it does not hold a delivery that an interrupted stage
  already queued, which is handled like any other and can be sent and committed
  in the same resume call that then raises the lookup's error. Any exception from the evaluation call of a handoff
  that can cause delivery holds the task the same way, and so does an exception
  from the read of the issued permit that follows it. A permit that an
  interrupted stage already queued is only
  finished. An unused permit never staged whose reservation the Ledger reports
  inactive or invalidated releases the task without staging the delivery; one
  that the clock, which the example shares with the Ledger, reads expired
  without a recorded invalidation is staged, and the resend check
  refuses it while that clock reads it expired. While the windows are open,
  such a delivery, never marked as sent, is settled as refused once the Ledger
  reports the permit invalidated. The resend check itself invalidates nothing:
  until another Ledger operation invalidates the permit, a window closes or the
  clock steps back before the permit's expiry, the delivery stays `PENDING`
  and keeps its capsule revision; after such a step back, a later resend check
  can pass. A resume that finds a window closed marks such a never-sent delivery undelivered
  and its commit asks for a failed delivery (`commit()` alone answers `PENDING` while the
  delivery is being made or uncertain), and a refusal of that commit settles the delivery as refused only when the permit's recorded
  invalidation reason matches the refusal code; while the clock reads the
  permit expired and the declaration still accepts commits, the Ledger refuses
  that commit with a reason it holds as the permit's invalidation (an earlier
  one, the grant's code or `PERMIT_EXPIRED`), so that rule settles the delivery
  as refused; once the declaration no longer
  accepts commits, it stays `PENDING`. A consumed permit never staged is an integrity failure
  and keeps the task on hold. Capsule revisions are derived from the queued
  deliveries: a delegation holds its revision while unsettled and once a send
  of it may have started, and one settled as failed or refused without ever
  being marked as sent holds none. A delivery marks a send before it calls the
  transport. Payload bytes under evaluation reach the store
  only when a permit is issued, and each step of a resend, its clock reads
  included, runs per permit so that one failure does not stop the others.
- In the task-handoff example, a delivery counts only when the transport's
  acknowledgment is complete, with the status `STORED`, a non-empty string
  attempt identifier and a 64-digit hexadecimal payload digest, and the
  transport row of that attempt carries a non-empty string slot and attempt, a
  key shaped like a permit hash, and the payload as bytes. A refusal status,
  `CONFLICT` or `REFUSED`, or a complete acknowledgment whose digest or row
  names another slot, attempt, permit or bytes, fails the delivery; any other
  answer, an incomplete or unrecognized one included, a transport error
  or an answer that cannot be read, a refusal whose text UTF-8 cannot encode
  among them, leaves it uncertain, and `resume()` can send it
  again under the same permit after its checks. The acknowledgment is read once, as one
  canonical snapshot, and its digest is taken from that snapshot. The reference transport queues a stored
  envelope that never reached the inbox and never queues one twice; `accept()`
  keeps the envelopes it reads before it acknowledges them to the transport, so
  an interruption between the two loses none. A commit reuses the execution
  request it saved only when the Ledger already records an execution for the
  permit, so after a lost Ledger response the Ledger returns the stored receipt
  and the example its outcome and receipt hash; if other code recorded a
  different request for that permit, the Ledger refuses the saved one with
  `EXECUTION_REPLAY_CONFLICT` and the commit stays `PENDING`; if reading that execution
  back is refused, it stays recorded and waiting. Until an execution that the
  Ledger records for a stored or undelivered delivery, a failure included, is
  settled locally, which for a transition means applied and marked so, an
  application an interruption cut short included,
  the task takes no other transition: a new handoff is refused with
  `TASK_UNRECONCILED`, or raises the error of the Ledger read of recorded
  executions when that read fails, and other commits of the task wait. `resume()` first applies recorded transitions, then
  commits staged deliveries that need no transport. Before resending an
  uncertain or interrupted delivery, it checks the task head and permit.
  If a recorded execution still awaits read-back, both resend and commit
  for that task wait. Other tasks can continue.
  The first send of a handoff makes the same checks as a resend, so an `ALLOW`
  that arrives after a window closed or the permit expired sends nothing, and
  `handoff()` then reports `transport` as `None`. Neither sends a delivery whose
  capsule or task window is found closed: the window is checked before the
  authority check and again immediately before the send, and the Ledger is
  asked to record a failed delivery once the delivery is committed: at once,
  unless the handoff holds before commit; a window that closes after that last check can still let the
  envelope reach the transport.
  If the window closes during the send itself, the envelope may still reach
  the transport; the commit asks the Ledger to record a failed delivery if
  the window is closed when it builds its request. Immediately before the send the
  permit's time bounds are checked too, by the SDK's rule for them: a permit that expired during the authority check while the
  windows are still open leaves the delivery unsent and reports `PENDING` with
  `PERMIT_EXPIRED`; a window that closed as well leads to a commit that asks
  for a failed delivery, which the Ledger refuses; while the declaration still
  accepts commits, the delivery then settles as refused under the
  commit-refusal rule. A reading more than five seconds before the permit's
  issue, after the clock stepped back, reports `PENDING` with
  `EXECUTION_TIME_PRECEDES_PERMIT`; a commit stamped at such a reading is
  refused with that code once the Ledger's earlier checks pass, and that
  refusal records no invalidation, so the delivery stays `PENDING`; a commit
  stamped once the clock reads no more than five seconds before the permit's
  issue passes that check, so the Ledger records the failed delivery when its
  other checks pass, and an expired permit is refused as above.
  `commit()` takes the permit hash in either case. Only a
  delivery being made or left uncertain is sent: `deliver()` refuses any other
  record with `DELIVERY_STATE` before the transport is called, and
  `send_checked()` before it reads a window, so a stored or settled delivery
  keeps its state, is not sent again and its transition is not applied twice. A recorded failure
  returns `FAILED` with its receipt hash. If the Ledger refuses the commit, the
  example checks the permit. It returns `REFUSED` only if that permit is
  unused, its reservation is inactive and its invalidation reason matches the
  refusal code. Otherwise, including when it cannot read the permit, it
  returns `PENDING`. Both outcomes retain the original commit code. A commit
  that asks for a failed delivery is checked like any other, the declaration
  before the permit. While the declaration still accepts commits and the clock reads the
  permit expired, the Ledger refuses it with the invalidation already recorded
  for the permit, if there is one; otherwise it refuses it with
  `PERMIT_EXPIRED`, or with the grant's code (`AUTHORITY_EXPIRED` or
  `AUTHORITY_REVOKED`) once the grant has ended or been revoked, and records
  that reason as the permit's invalidation,
  so the rule above returns `REFUSED`, not `FAILED`, when it can read the
  permit. Once the declaration no longer accepts commits, as after its
  validity ends, the Ledger refuses the commit with the declaration's code and
  records no invalidation: the delivery stays `PENDING`, and a delegation
  keeps its capsule revision. While
  another recorded execution of the task waits, the example returns
  `PENDING` after reading recorded executions and without submitting a commit.
  The evaluation lookups are made per task: a lookup refused with
  `DECISION_UNKNOWN` releases the task, and any other `Exception` there leaves
  that evaluation pending, not a delivery already queued. Every other
  transport and Ledger call, the read of recorded executions included, is made
  per permit: one that raises an `Exception` leaves its own permit unsettled,
  and while that permit's recorded execution stays unsettled the other
  commits of its task wait too. A commit, and the authority check before a
  resend, also read the recorded executions of the task's other permits in
  the stored or undelivered state: while that read fails, the permit waits
  too, even if no other
  transition is recorded. The first such error reaches the caller after
  the other permits were tried, without that call's results; an error of the
  permit read after a commit refusal leaves that commit `PENDING` instead. `commit()`
  then answers a permit whose execution was settled locally with
  `REPLAY_REFUSED` and its recorded `COMMITTED` or `FAILED` outcome. A
  permit already marked as definitively refused returns `REFUSED` again. A refusal the Ledger returns to a commit is an outcome,
  `PENDING` or `REFUSED`, not an error, and a delivery still uncertain after
  its retry is not in the result of `resume()`: it stays pending. The SDK's
  `IntegrityViolation` is a subclass of `ContractViolation`, so the example
  answers an integrity failure that the Ledger raises at a commit, or at the
  authority check before a resend, as it answers a refusal. Calls are serial, so a slow call delays the
  permits after it and can let their windows close, and a call that does not
  return holds them back. Each `COMMITTED` receipt applies its transition
  once, from a plan computed before the first change; a `FAILED` receipt
  applies none. The receiver accepts a confirmed delivery after the Ledger
  records the matching commit and the example applies it; an accepted digest
  reports that delivery and does not say that the slot still holds the task,
  since a later transition can already be recorded, nor which capsule is the
  current assignment: after an escalation and a new delegation to the same
  slot, one read can accept both, and the current one is the top of the task's
  stack. A matching
  unconfirmed row stays held until the Ledger records an execution for the
  permit or this orchestrator marks the permit refused. If it is still
  unconfirmed then, the reader rejects it.
- The task-handoff example trusts its transport: no receipt comes from the
  receiver itself, so after a transport acknowledges an envelope without
  queueing it, a `COMMITTED` receipt for that delivery still moves the task,
  and the reference transport hands the
  stored bytes, and `get()` the stored content, to any code in the process. The
  payload and the record of a delivery the transport refused stay in memory. A
  transport supplies `send`, `row`, `show` and `ack`, and its `ack` accepts an
  attempt it has already taken off the queue; the reference `ack` marks only
  an attempt whose stored row names that slot. An attempt identifies one
  permit and payload digest within a slot for the lifetime of the transport,
  including after acknowledgment. The reader acknowledges a visible envelope
  with a unique, confirmed binding when the delivery record names no other
  attempt. An acknowledgment can clear other rows
  for the same attempt in its slot. The reader retains an unconfirmed row, or
  a row of an attempt the delivery record does not name,
  matching a staged permit, slot and payload in its local snapshot until the
  Ledger records an execution for that permit or this orchestrator marks the
  permit refused after reading its invalidation.
  Rejected rows left in the transport queue can recur on later reads. The
  reader accepts a valid copy alongside unrelated copies and remembers which
  attempts it has accepted during the life of the reader.
- In the task-handoff example, returns and escalations must fall inside the task
  opening window and delegations inside their capsule window. The windows are
  checked when the Ledger evaluates the handoff, against the example's clock
  before each send, and again when it builds the commit request; the receipt carries the Ledger's
  trusted commit time, which can be later, and the example does not bind the
  task deadline to it. A window counts as closed whenever the example's clock
  reads outside it, so one that has not yet opened because the clock stepped
  back counts as closed too. Delegations, returns and escalations draw on one
  structural budget of the declaration with no reserve for exits, so an admitted
  task can be unable to return once that budget is spent. A document that UTF-8
  cannot encode is refused before staging. A payload refused at evaluation is
  dropped unless an earlier call stored the same bytes; a payload whose commit
  is refused stays with its record. Committing a fallback permit returns
  `NOT_STAGED`: the example records no execution for it and leaves the permit
  unused. The quickstart reports each failed check with its own marker; a
  return that the handoff reports as refused at evaluation or not committed is
  reported as `RETURN_NOT_COMMITTED`, and an exception from the handoff
  propagates. The profile's escalation description no longer reads as a
  condition that the Ledger checks.
- The local-release and task-handoff checks census ordinary methods of
  top-level, undecorated `unittest.TestCase` classes in flat test suites.
  Nested test modules and packages, duplicate identities, and unsupported
  declarations including async and generator methods stop the check with a
  named diagnostic. The census uses Python source-encoding rules. Each run
  must give the same qualified test identities with their multiplicities
  in verbose output and in a JSON receipt. The suite process records a success
  in that receipt only when unittest calls the declared method on the same
  test instance that succeeds. The run must print one unittest summary line, `Ran N tests in S.SSSs` as a whole line,
  and its verdict is the
  first verdict line after it in the same stream, which must be a bare `OK`: an
  `OK` printed before it, after it or in the other stream does not count, and a
  skipped test shows there as `OK (skipped=N)`; a verdict line that another
  thread writes between the `Ran` line and the verdict cannot be told apart
  from it. The acceptance runner reads a unittest step's verdict the same way,
  and it reads every step's count and marker lines only from the start of a
  line; every line of a count's family (`NAME=` of any outcome), and of the
  package verifier's source mode and external source checks, is read whatever
  its value, and there must be one. It prints each step's output indented by
  four spaces between the step's `START` and `PASS` lines, so that no line of a
  step's output, a nested run's included, reads as one of its own. The steps
  and the example commands run with colour off (`PYTHON_COLORS=0`): from Python
  3.14 unittest can colour its verdict. The task-handoff mutation check requires
  one successful summary and one passing row for every declared case.
- The specification states that a commit which reaches the engine's state-anchor
  check is refused with `STATE_ANCHOR_CHANGED` when the anchor the executor
  presents differs from the permit's, and that the task-handoff example presents
  its current task head when it builds a commit request, so a commit request it
  builds after another committed handoff has replaced that head is refused, with
  that code when it reaches the check. It lists the task-handoff profile in Appendix B
  and gives the grammar of event times and the receipt's `recorded_at`. It also
  names the registry projection's closed field set and separates the one-bit
  executable decision from the three-valued disposition, here and in the core
  crosswalk. It states that, other conditions unchanged, a new request after
  the window can tell a window refusal from a refusal by the debited structural
  budget, that a refusal caused by active reservations can give the same
  picture once they are freed, that an exact replay of a refused request that
  passes the checks made before the idempotency lookup returns its original
  refusal without a new evaluation, so after a refusal only a new
  request obtains a fresh evaluation, and that a production adapter uses the
  evidence it resolves and the controls it derives in place of the connector
  claims as gate inputs; the OpenAPI contract's description of evaluation now
  says the same. Its failure matrix states that, once the
  authorization, resolver and evidence checks pass, a manual-review flag
  returns `MANUAL_REVIEW` when no ambiguity flag is set, every prerequisite
  holds and no hard-block flag is set. The registry projection is called closed instead of
  hash-only, since it also carries identifiers, versions, the core anchor,
  status, activation time and the revocation flag; the OpenAPI contract's
  descriptions and the summary of the projection read, and the registry record
  schema's title, change accordingly, the contract's version becomes
  01.13.02, no validation rule changes, and the `registry_policy.mode` value stays
  `HASH_ONLY`. The banking
  questionnaire crosswalk uses the same word, and the banking profile and its
  synthetic declaration, grant and intent are rebound to the new bytes, so
  their hashes change. The SQLite store selects state by declaration hash.
  If it contains only the former declaration, opening the new declaration
  starts from its initial state. If the selected row has a different profile
  hash, loading it fails with `STATE_PROFILE_MISMATCH`. The contract-regression
  row of the coverage table also counts the regressions of the acceptance
  checks. The README, the runbook and
  the runtime schema state that `issued_at + ttl_seconds` can exceed
  `expires_at` by less than one second.
- Include the task-handoff example in package acceptance. Run acceptance with
  Python 3.11, 3.12 and 3.14 on Linux x86_64 and ARM64, Windows x64, Windows on
  ARM with an x64 interpreter, and macOS ARM64. Each cell first prints the
  commit it checked out, as `CI_CHECKOUT` with its head, and then the
  interpreter it runs, as `CI_RUNTIME` with its version, build platform and
  machine, the runner's architecture and the optimization level. The example
  gate counts the checks that completed against its declared list of checks,
  and fails with `EXAMPLE_CHECKS_INCOMPLETE` when one did not run, instead of
  printing a fixed total.
- The document target of the local release example and the state witness
  service no longer resolve their bound address back to a host name at start.
  Where reverse lookup is slow, as on hosted macOS runners, every start waited on
  that lookup, and the example's scenario tests stopped waiting after ten
  seconds. A test of the acceptance journal now resolves its temporary output
  path: on Windows and macOS that directory can be reached through a short or
  linked name that differs from the resolved path the acceptance runner writes.
  The test of the target's start waits ten seconds for its port line, as the
  scenario does, and a start that hangs fails by name instead of holding the run.
- When a request's claims fail the checks of more than one resource, the effect
  gate takes the resources in ascending `resource_id` order, as the commit-time
  window check already did, so the architect's reason is the same in every run;
  the specification (6.3), the README and the runbook state this order.
  Before, it took them in the iteration order of a set, which follows Python's
  string hashing: with the amount over its per-intent limit and the count over
  its window, the recorded reason was `RESOURCE_PER_INTENT_LIMIT` under some
  values of `PYTHONHASHSEED` and `RESOURCE_WINDOW_LIMIT` under others. The
  disposition and the operator's `message_code` were the same either way. The
  identifier and hash checks of the declaration's governance, the authority
  grant and the intent walk their fields in a fixed order, so when two fields
  are malformed the refusal reports the same one in every run. A regression
  test runs a two-limit refusal under twelve hash seeds. Another scans every
  Python module under `sdk/python` for unsorted iteration, joining, element
  selection and printing of explicitly created or set-annotated values. It
  follows assignments, ordinary imports and function and method results, and
  flags unknown consumers of a traced set for review. Dynamic module loading
  and runtime monkey-patching are outside this source check.

## 01.13.01

Paired with Spectrum `v00.13.02` for the recorded source-release example.
Its exact Spectrum revision is `7c1be4c3645c9e3d07da9a310b6b3fad0cce283f`.

The candidate numbered 01.09.05 was not released; its changes are released
here. The recorded example runs the thirteen-binding composition of that
Spectrum release and committed after synthetic activation, with 435 packaged
source files and 25 recorded exclusions; Delta E is pinned at
`f76477caa9cbe482a42a8a43797353dfc686d28e`. Spectrum `v00.13.01` was not
recorded: its 26,737,728-byte cover image is above the 16 MiB limit for every
committed blob, and the release refused it with `SOURCE_BLOB`.

The included local launcher transcript was captured at `b5448e66e7449f7e92d490a72b65a521b89b231a`.
A separate Linux aarch64 development run reached `COMMITTED` after synthetic
activation with Spectrum `ef283a87c1f45ac29446d449afe05e04f0f5f9d6` and
Delta E `2880f0bec485b187bf8fa068699aa83cf270a5b6`.

- The development branch `release-deltae-crown2` exercised thirteen pinned
  layers — the seven original submodule layers, Delta E as the new NC25-Delta-E submodule,
  and the three Crown 2 source works (Mirrors, Warrior III, Body IV) as pinned submodules —
  with Probe VI and Crown 2 as root-bound tracked trees. The observation runs the root
  launcher `tectonica.py` over all thirteen layers, records every layer's result separately
  (the works carry no stitch: the launcher pins and checks them, no child runs them),
  attributes a mid-launch refusal to the refusing layer (completed layers keep their own
  result; layers that never ran are `NOT_MEASURED`), bounds and hashes each connection's
  output separately under the unchanged total ceiling, verifies the digests each child
  reports for its own sources against the measured snapshot (`SOURCE_MISMATCH` refuses that
  layer), classifies the `xiv_stitch: FAIL`, `Delta E: <code>` and `Crown 2: <code>`
  refusal shapes, and digest-pins every executed source file, including the adapter modules
  and the harness entry files. The recorded transcript fixture is a real, fully successful
  launch of the thirteen-layer branch and doubles as the drift canary.
- The source-release example packages the committed source files of the root and all
  pinned layers. **Format change:** the manifest and result formats move from
  `nc25ol-spectrum-source-release/v2` / `nc25ol-spectrum-local-release-result/v2` to
  `.../v3`; the result adds `archive_limit_bytes` and `archive_headroom_bytes` next to the
  unchanged `excluded_file_count`. Files ending with an image, video, PDF or nested-archive
  suffix (`.gif`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.mp4`, `.webm`, `.mov`, `.pdf`,
  `.zip`) are recorded with hash and reason `IMAGE_SUFFIX` instead of packaged; no other
  filter exists, and the rule looks at the path suffix only. Readers of the v2 formats must
  adapt.
- The local document gateway ceiling moved from 4 MiB to 16 MiB at its single source
  (`document_release.MAX_BODY`), so the wire body ceiling and the decoded-document and
  source-archive limit (half the ceiling) stay consistent; the release archive limit is now
  8 MiB. Reason: the thirteen-layer composition's committed sources fit once whole trees
  ship without media, preprints and packed companion copies, and the owner chose to ship the
  whole trees. A local development run committed a 2,092,431-byte archive within the
  8,388,608-byte ceiling, with 26 recorded exclusions.
- Windows portability, fixed as a class: `with sqlite3.connect(...)` used directly as a
  context manager never closes the connection (the sqlite3 context manager only commits or
  rolls back), and an open connection kept `lineage.sqlite` undeletable on native Windows
  (`PermissionError: [WinError 32]` in `semantic_contracts`). All seven occurrences now use
  `contextlib.closing` with an explicit `commit()` where the old block relied on
  commit-on-exit. A stdlib-only static guard in the core suite scans every tracked Python
  file and fails, naming file and line, on the banned form; a mutation runner plants it in
  a copy and proves the guard reddens first. Behaviour is unchanged: the same commits,
  isolation levels and error paths.
- Both examples keep their existing guards: clean quiescent checkouts with exact pins, no
  network, no activation of declarations, `measurement_to_declaration` and `full_regime_w`
  stay `NOT_EVALUATED`, and observation reports stay non-executable.
- The contract regression that plants a `result.json` from a run on another commit now
  replaces every occurrence of the recorded commit. With Probe VI and Crown 2 bound to the
  root, the commit stands three times in `source.revisions`, and replacing only the first
  occurrence changed `Crown2` and left the Spectrum revision that the pair check reads. The
  planted result is now required to name the other commit as its Spectrum revision.

## 01.09.04

Working mode is the default and requires protected state and an independent signed state witness. Configure both before upgrading an existing connector. A working-mode invocation without protected state is refused with `PROTECTED_STATE_REQUIRED`. Demonstration mode is an explicit choice for examples. See [State witness](STATE-WITNESS.md) for configuration and recovery.

Rollback protection assumes independent administration of the witness and its keys. Anyone able to roll back local storage must also be unable to use the engine's `signing_key`, which authenticates local state. A writer with that key can present an older state as a new pending update.

If restoring an outbox backup brings back a `PREPARED` row whose permit was already consumed, the bridge now records `RECONCILIATION_REQUIRED`. Check the outcome in OTCS before attempting the operation again. Other dead permits in `PREPARED` still give `NOT_EXECUTED`.

Paired with Spectrum `v00.09.02`. This Ledger-only revision answers an
independent review of 01.09.03: it closes the defects the review reproduced
and states the limits it found.

Upgrading from 01.09.03: every declaration must carry `revision`
(`revision_index`, `predecessor_declaration_hash`, `revision_budget`); a
declaration without it is refused with `DECLARATION_FIELDS`. Give an existing
declaration `{"revision_index": 0, "predecessor_declaration_hash": null,
"revision_budget": <the number of revisions its connector may ever have>}`.
The mapping witness hash now covers the witness
together with the `profile_id` and `domain.domain_name` of its profile, so every
profile's `witness_hash` changes, and with it the profile hash, the
declaration's `profile_binding.profile_hash` and
`mapping_witness_binding.witness_hash`, the declaration hash, and the
`binding` of grants and intents. Recompute the witness hash with
`mapping_witness_hash(profile)`. State persisted under the former hashes is not
restored. A profile that gives an action whose effect class mutates external
state a structural cost of zero is now refused with
`EFFECTFUL_ACTION_ZERO_COST`.

- Counts declaration revisions and stops them from replenishing the
  structural budget. A new `DeclarationLineage` registry holds one lineage per
  connector: the genesis opens it and fixes `revision_budget`, a second
  genesis is refused, `close_for_revision` closes the head for one named
  successor and records `DECLARATION_SUPERSEDED` with the capacity it carries
  (remaining capacity less active reservations), and the successor activates
  only as the next index after a closed head that names it, under the same
  budget and within it, with at most the carried capacity. A superseded
  declaration (new registry and engine state `SUPERSEDED`) admits no new grant
  or evaluation; permits issued before may still commit. Without the registry
  only a genesis activates, and a re-versioned declaration that presents
  itself as a new genesis still starts with its full capacity: the counter
  binds only the declarations admitted through one shared registry, which the
  deployment must use for every engine of the connector. Before this, a new declaration version restored
  the full capacity at no revision cost, which the core's two-budget closure
  forbids; crosswalk `A53-A59-REVISION` and section 14 now describe the
  mechanism. New refusals: `DECLARATION_REVISION`, `REVISION_INDEX`,
  `REVISION_BUDGET`, `REVISION_BUDGET_EXHAUSTED`, `REVISION_PREDECESSOR`,
  `REVISION_LINEAGE_REQUIRED`, `REVISION_LINEAGE_EXISTS`,
  `REVISION_LINEAGE_UNKNOWN`, `REVISION_PREDECESSOR_NOT_HEAD`,
  `REVISION_INDEX_NOT_NEXT`, `REVISION_BUDGET_CHANGED`,
  `REVISION_PREDECESSOR_NOT_CLOSED`, `REVISION_NOT_HEAD`,
  `REVISION_ALREADY_CLOSED`, `REVISION_SUCCESSOR_HASH`,
  `DECLARATION_SUPERSEDED`, `LINEAGE_INVALID`, `LINEAGE_KEY_REQUIRED`,
  `LINEAGE_PATH`, `LINEAGE_MAC_FAILURE`, `LINEAGE_SHAPE`.
- Binds the mapping witness to its profile. A witness copied unchanged into a
  profile with another identifier or domain name used to validate; it now
  fails as `WITNESS_HASH_MISMATCH` until it is hashed for that profile. Whether
  the mapping holds for a domain remains a review obligation.
- Refuses an externally mutating action with zero structural cost, which
  committed without ever touching the structural budget, so a declaration with
  capacity zero admitted it without limit.
- Lets the independent reader check that a later observer export extends a
  retained one (`verify_extension`, `--previous`), refusing a shorter export
  with `EXTENSION_SHORTER_THAN_PREVIOUS` and a forked one with
  `EXTENSION_FORKS_PREVIOUS`. A retained export is a partial external anchor
  against a rolled-back or forked private ledger; READING.md states its limits.
- Moves the observer export to format `nc25ol-observer-export/v2`: each grant
  revocation and declaration supersession becomes a `GOVERNANCE` record
  (`AUTHORITY_REVOKED`, `DECLARATION_SUPERSEDED`) with the event's own time and
  subject, so a cold-start rollback that removes an exported revocation is
  visible to the extension check. The reader verifies v1 and v2, counts
  `revoked_grants` and `superseded_declarations` for v2, and refuses an
  extension across formats with `EXTENSION_FORMAT_MISMATCH`. Permit
  signing-key revocations append no event and are not projected. Grant and
  declaration identifiers become public in the export.
- Refuses a signed export in which a committed execution has no earlier
  authorization under the same `subject_ref`
  (`RECORD_COMMIT_WITHOUT_AUTHORIZATION`).
- OTCS bridge: a definitive rejection of a retry from `CALLING` or `AMBIGUOUS`
  can no longer be recorded as a failed execution or as `NOT_EXECUTED`: the
  earlier call may have committed, so the row goes to
  `RECONCILIATION_REQUIRED` with `OTCS_REJECTED_AFTER_PRIOR_CALL`. The port
  contract requires a known project-scoped key to be answered with its
  original receipt before any head comparison. OTCS digests travel on the wire
  and stay in the stored receipt exactly as OTCS supplied them; comparisons
  ignore case.
- OTCS bridge: a downstream call holds its outbox row under a lease (new
  columns `lease_owner` and `lease_until`; constructor argument
  `call_lease_seconds`, default 120, at most 900). `recover` refuses a row
  whose lease is live with `OTCS_CALL_IN_FLIGHT` and takes over only an
  expired one; a worker whose lease was taken over writes nothing and raises
  `OTCS_LEASE_LOST`. Before this, a recovery run during an in-flight call made
  a second downstream call, and with a port without idempotent replay a second
  effect. The lease must exceed the port's call timeout. New refusals:
  `OTCS_CALL_IN_FLIGHT`, `OTCS_CALL_LEASE_SECONDS`, `OTCS_LEASE_LOST`.
  Upgrading: the constructor adds the two columns to an outbox of 01.09.03,
  and an outbox so migrated is refused by 01.09.03; a `CALLING` row written by
  01.09.03 has no lease and counts as expired, so drain 01.09.03 workers before
  01.09.04 workers run recovery.
- States, in the README, the specification, the runbook, the authoring
  checklist and the core crosswalk: that across time the disposition tells a structural
  refusal from a window refusal, so resubmissions count as probes; that the
  engine never retires a state anchor and the downstream compare-and-swap is
  the load-bearing state check; the two meanings of halt and the permit-level
  integrity failures that halt only their own call (section 7.4 corrected,
  crosswalk `T67-HALT` aligned); that the event key cannot rotate within a
  chain; that commit refusals name a gate to the executor; that response time
  can reveal the stage; that the submitted `committed_at` is not stored; that
  `intent_id` is not unique and is published by the observer export; the OTCS
  port the bridge requires and how the public OTCS registry differs from it;
  and the forbidden-effect and history wording of the crosswalk.
- READING.md says what `OBSERVER_EXPORT_PROJECTION_MISMATCH` actually guards
  (two copies of one mapping diverging, not tampering) and that the signed
  statement carries no time and the export key has no revocation in the format.
- The declaration field census classifies `interfaces.off_limits_system_ids` as
  a declaration-consistency binding, not a runtime refusal, and records what a
  seal establishes and what the intent's history fields do.

## 01.09.03

Paired with Spectrum `v00.09.02`. This Ledger-only revision retains the recorded
Spectrum source observation and adds the connection and reading paths listed
below.

Upgrading from 01.09.02: a declaration written for 01.09.02 that still carries
any of the 17 removed fields listed in `DECLARATION-FIELDS.md` is refused under
01.09.03. The packaged declaration schema no longer admits them, and
`validate_declaration` names the unknown field under the code of its section:
`DECLARATION_FIELDS` for `predecessor_declaration_hash` and `evidence_refs`,
and `CONNECTOR`, `STRUCTURAL_BUDGET`, `GOVERNANCE` or `INTERFACES` for the
others. Remove those fields before upgrading. The declaration hash, the SHA-256
of the whole declaration, then changes: grants and intents must carry the new
hash in their `binding` and revocations in their `declaration_hash`, and state
persisted under the former hash is not restored (`STATE_DECLARATION_MISMATCH`).
An evidence resolver must return plain JSON values; output that cannot be
copied or read as such yields a generic non-executable refusal.

- Adds a local document-release quickstart with expected output showing one
  committed action, exact replay, consumed-permit refusal, and refusal without
  issued authority.
- Validates adapter POST bodies against their packaged JSON schemas before
  calling the engine, with field-path refusals and a closed refusal if schema
  validation is unavailable.
- Classifies the declaration and registry fields by runtime use. Removes 17
  format-only declaration leaves and the nine corresponding refusal codes;
  the remaining limits and external responsibilities are explicit.
- Adds a separately verifiable observer export: the operator signs the chain
  head with Ed25519, and an independent reader checks the events and signature
  against an externally pinned key fingerprint without importing the engine.
- Extends the acceptance and package checks to the field census, reader,
  failure-surface records, and the exact document and manifest bytes.
- Reads evidence resolver output as plain JSON values inside the refusal
  guard, so the gate and the permit hash see one value, and records
  authoritative resolver failures, including output that cannot be copied or
  read, as generic non-executable refusals without exposing authorization
  progress or leaving the request key reusable. Evidence message types, intent
  identifiers, references and statuses, submitted or resolved, must be native
  strings.
- Requires native Python identity and role strings, and recognizes lists by
  their real type in JSON conversion and the secret and forbidden-field
  walkers; mappings there are still recognized by their interface. Arbitrary
  Python objects supplied in process remain outside the reference JSON
  boundary.
- Keeps observer exports within the independent reader's count and canonical
  byte limits; documents instance-attribution and late-report limitations.
- Evaluates resource windows with exact integer elapsed time, including very
  large positive windows and the inclusive microsecond boundary.
- Names the reading and field-inventory documents in the documentation licence
  and checks root-document coverage.
- Returns the coarse `REFUSAL`/`EXECUTION_DENIED` result for an exact replay of
  an evaluation whose permit a policy has since invalidated, where 01.09.02
  answered 400 with the reason, without a second decision or event; the
  detailed reason stays in architect permit state. A state-anchor mismatch at
  commit invalidates the permit and releases its reservation, and restoring the
  old anchor does not revive it. A consumed or expired permit still answers
  `PERMIT_ALREADY_CONSUMED` or `PERMIT_EXPIRED` after its signing key is
  revoked, and a revocation leaves a permit whose window had already closed
  expired rather than revoked.
- Checks a persisted snapshot before installing any of it. A stored state that
  fails the check is refused under an integrity code, which the HTTP adapter
  answers with 503; 01.09.02 answered a stored contract fault, such as a
  missing field or a malformed timestamp, with 400. The running engine's state
  and verifier registry stay as they were. Every stored record is held to the
  form the engine writes it in: a grant to the grant contract, less the expiry
  check that belongs to the moment of issue; a decision, a permit body, an
  idempotency result and a replay receipt to their fields, the permit body and
  the receipt under their own hashes; and an event the chain has verified to
  its fields and to the payload fields the observer projection reads. A grant
  whose permitted actions are stored as one string is refused, where it was
  read as text and every action whose identifier occurs in it passed the
  grant's action check. A value nested deeper than any record admits, and
  stored text the parser cannot read, are refused as well.
- Stops the secret-name guard from refusing identifiers the profile declares: a
  declared flag, resource or action named like a secret is evaluated, while
  undeclared keys, free-form mappings and all values keep the guard.
- Refuses a C1 control character in a request path with the same opaque 404 as
  C0 and DEL, reading the path as UTF-8 when the whole of it decodes and one
  character per byte when it does not. U+2028 and U+2029 are not control
  characters: a selector carrying them in UTF-8 is answered 400 as malformed,
  as in 01.09.02, and the error message now shows each as one character, not
  as its three bytes.
- States in the OpenAPI contract the identifier pattern of the registry
  `connector_id`, the 404 for a path that carries a control character, and that
  ambiguity flags are among the connector claims a production adapter must not
  trust. The specification, runbook and profile authoring checklist name
  ambiguity flags the same way.
- Corrects the OpenAPI contract, the specification and the runbook on what
  resolver output binds: the permit's own request hash. The request hash on the
  operator result and the architect decision covers the submitted intent and
  evidence bundle, not the resolved results.
- Corrects the specification where 01.09.02 said more or less than the code
  does: only a profile-seal, declaration-seal or event-chain failure blocks
  every later operation while the damage remains, and any other integrity
  failure refuses only the calls that meet it; commit checks grant revocation
  and expiry, permit expiry, signing-key revocation and declaration validity
  again, but not evidence status or derived controls; a permit seals its
  effective lifetime. It also names the order in which control results apply
  and more permit-state changes that append no event, states the four commit
  refusals that keep the permit invalidated instead of restoring the pre-call
  state, states secret exclusion as an integrator duty with the engine's
  key-name scan as its only check, and lists the observer-export reader in
  Appendix B.
- Aligns two entries of `core/nc25-core-crosswalk.json` with the
  specification's anti-probing duty and states there that the reference
  adapter has no rate limiter and no probe alerting.
- Fixes the host-system field in the specification document's archive, so the
  operating system that runs the builder no longer changes its bytes; a
  byte-identical rebuild still needs the locked dependencies and the same
  Python and zlib. The builder reads its core anchor from
  `SOURCE-MANIFEST.json` and lists every acceptance step, the declaration field
  census included.
- Requires `python-docx` for the acceptance suite, whose regression tests now
  import the specification builder; the README says so.
- Corrects the banking questionnaire crosswalk, which named interface services
  removed from the declaration. The banking profile and its synthetic
  declaration, grant and intent are rebound to the new bytes, so their hashes
  change. The reference profiles, declaration and crosswalk keep their versions
  through such a rebinding: the README now says the version rule binds approved
  production artefacts, not these synthetic fixtures.
- Brings the README files, runbook, security and reading guides and the SDK
  docstrings in line with the code: the local-release example's nine-step
  acceptance suite, the directories the coverage check leaves out, refusal
  counts without reasons, the export-only `EXECUTION_COMMITTED` code, the
  fixture declarations' expiry, the conformance suite's exit without optional
  libraries, the integrator's duty to keep secrets out of evidence values, the
  commit refusals that keep a permit invalidated, how long a retired signing
  key's permits stay verifiable, what a restore checks in a persisted snapshot
  and what it trusts as written, and that without resolvers the engine takes
  connector evidence statuses and declared flags as given.
- Corrects the OTCS bridge's comments on how deep a stored row nests an
  admitted document, on the eight reasons a permit is not live on recovery,
  and on where a receipt's own code runs while it is admitted.
- Scopes the acceptance report's geometry counts to the automated geometry
  audit that produces them.
- Validates every shipped profile in the conformance suite, fails it when a
  profile directory has no checks of its own, reports its HTTP adapter part as
  `NOT_RUN` instead of failing when the date-time format checker is
  unavailable, and keeps a real failure failing under pytest.
- Checks in the conformance suite that the OpenAPI contract declares exactly
  the route-path parameters and the operator route's Idempotency-Key header,
  and that each, followed through every reference, is a string with the
  engine's own validation pattern in a form ECMA-262 reads as Python does.
- Corrects the 0.0.8 entry on the conformance suite: its status check compares
  a curated table of route statuses with what each route declares, and the
  table is not derived from the statuses the adapter is observed to emit.
- Grounds the acceptance figures in checks that can fail: a unittest step's
  total is its module's declared test count, steps no longer inherit mutant
  overrides, and the mutation tools count what ran against a named inventory.
- Reads an acceptance number for the specification and the package verifier
  only from a name its module binds once, by a top-level assignment; a second
  binding of any form, an import or a definition of the same name included,
  is refused, and a counted test class must be defined once.
- Refuses an acceptance report rebound with `--rebind-only` in every run but
  the acceptance run with `--json-output`, whose results regenerate it, so its
  figures count only after that run rewrites them; the final run and CI refuse
  a report no passing run has rewritten.
- Lets the package verifier record a failing check and continue instead of
  blocking every later check, and run standalone when the source-manifest
  input list is malformed. The verifier also checks the census test count and
  the core anchor the shipped document prints against their sources
  (`PACKAGE_CHECKS=64/64`). The failure-surface acceptance step prints its
  child's output when no receipt line arrives.
- Counts a field-census source anchor only in code; a string literal or a
  docstring that quotes it no longer satisfies it.
- Tests the reader's isolation in a fresh interpreter that loads only the
  reader, without writing bytecode into the package.
- Strengthens several regression tests so that each fails when the property
  it names is broken.
- Counts and names bare re-raises in the failure-surface inventory, derives
  the invalidation-reason code set from the writes that set it, and credits a
  bridge pair table's codes only to the call that takes its code from the loop.
  The inventory also asks OTCS bridge refusals whether their code lies outside
  the bridge's vocabulary, counts a smaller recorded selection or a new foreign
  code as a regeneration loss, and hands the observed refusal code only to test
  readers. The restore path's translation of a caught refusal adds no code of
  its own.
- Charges a new dynamic emission point as a loss when the failure surface is
  regenerated and lets one become static for free; every published list
  declares whether it ratchets as coverage or as debt, and a list with no
  declared direction is refused.
- Reruns each test that fails in the recorded run alone twice, observed and
  unobserved, and blames the observation only when those two disagree; a
  disagreement with the recorded run's order is named separately. The reader
  suite, which no acceptance step runs, is rerun the same way, and the
  declaration-field census suite joins the recorded run.

## 01.09.02

Paired with Spectrum `v00.09.02`. Fixes three defects of 01.09.01 and adds
Python 3.14 to the supported versions.

- Evidence JSON read by the acceptance-report generator is refused past a depth
  bound of 64 before it reaches the parser. The parser's own limit belongs to
  the interpreter: a list nested 50 000 deep raised `RecursionError` on Python
  3.12 and parsed on Python 3.14, so the same bytes were refused under two
  different codes. They are now `EVIDENCE_JSON_INVALID` on every interpreter.
- A virtual environment made as `.venv` or `venv` in the package root is left
  out of the package manifest and of every package check, and git ignores both.
  Taken in, its files failed `no_build_artefacts` and
  `package_manifest_coverage`, and the `.docx` templates it carries stopped the
  acceptance run on `BOUND_DOCUMENT_COUNT:3`. README says where to make the
  environment.
- The runbook's optional pytest collection names its precondition: pytest is
  not in `requirements-lock.txt` and is installed separately.
- Python 3.14 is supported: the full acceptance passes on 3.14.4, the hashes in
  `requirements-lock.txt` cover its wheels, and CI runs 3.11, 3.12 and 3.14.
- The recorded source release (`examples/spectrum_release/RESULT.md` and its
  `result.json`) uses Tectonica Spectrum `v00.09.02`. Its archive packages the
  Spectrum root, whose README and CHANGELOG changed in `v00.09.02`, so the
  example was run again on that release; the new result replaces the record
  made on `v00.09.01`.
- The package verifier checks the pair with Spectrum: the pairing line of the
  current CHANGELOG section, the recorded source release's RESULT.md (its prose,
  table and reproduction commands) and its `result.json` must name one Spectrum
  release and one commit.
- The README files of the three local examples name Python 3.11, 3.12 and 3.14,
  as the package README and CI do.
- RESULT.md states that the Probe VI companion in Spectrum's `layers/ProbeVI`
  keeps its MIT licence; it had named only CC BY-NC-ND 4.0. It also says that
  the observation's `collection.stdout_sha256` depends on the absolute path of
  the Spectrum checkout.

## 01.09.01

- Adds a synthetic local example composing an OTCS registration preview,
  document release and declaration projection/objection exchange.
- Keeps preview generation separate from owner activation and execution
  authority; records uncertain cross-system completion as reconciliation.
- Pins the projected declaration to its initial bytes and active engine binding.
- Runs the example's component and integration checks and source mutations in CI.
- The local Spectrum source release example packages the committed source files
  of the pinned root and the XIV and XV layers. Files whose path ends with
  `.gif`, `.png`, `.jpg`, `.jpeg` or `.webp`, compared without regard to case, are
  recorded under `excluded_files` by path, mode, Git blob, size and SHA-256 with
  the reason `IMAGE_SUFFIX` instead of packaged. Other root gitlinks are recorded
  by path and commit under `pinned_layers_not_packaged` and are not read.
- Its manifest and result move to the formats
  `nc25ol-spectrum-source-release/v2` and
  `nc25ol-spectrum-local-release-result/v2`; the result adds
  `excluded_file_count` and `pinned_layers_not_packaged`. Records written in
  format v1 remain records of their own runs; no converter is provided.
- Adds connection tests for a fresh intent under a revoked grant, a resource
  window that slides and a closed registry field set, run for every shipped
  profile.
- The recorded source release (`examples/spectrum_release/RESULT.md`) uses
  Tectonica Spectrum `v00.09.01`: its root and its XIV and XV layers.
- The OTCS bridge commits a completed append at the ledger's own time, as it
  records a failed one; the receipt's effective time stays in the stored
  receipt. A receipt time more than five seconds ahead of the ledger clock, or
  more than five seconds before the permit was issued, no longer sends a
  completed append to reconciliation.
- A grant re-issued with a declared hash in another case replays the first
  issue, as the wire rule for hashes states, instead of failing with
  `AUTHORITY_ID_CONFLICT`.

## 0.0.11

- Binds every stored OTCS operation, intent and submitted evidence bundle to
  its authenticated NC2.5 admission decision before execution or recovery.
- Rechecks snapshots returned by outbox transitions before using them. Local
  admission evidence is excluded from the downstream request.
- Refuses legacy outbox rows without an admission snapshot using
  `OTCS_OUTBOX_ADMISSION`; such rows require operator reconciliation.

## 0.0.10

- Uses the project name NC25OL - Navigational Cybernetics 2.5 Open Ledger.
- Normalizes project and idempotency selectors before querying the OTCS outbox.
  SQLite primary keys must compare identifiers exactly, and outbox queries
  use binary comparison independently of the declared column collation.
- Validates every row in the acceptance table, including rows with compact
  Markdown spacing or a non-PASS result.
- Records the two material-specific licences separately in citation metadata.
  The code remains MIT; documentation and specification remain CC BY 4.0.
- Clarifies that recovery from CALLING or AMBIGUOUS requires a live permit.

## 0.0.9

- Adds an executable OTCS registry profile and a standard-library bridge inside
  NC25OL. The active NC2.5 profile and declaration
  remain the sole source of admissibility; OTCS contributes typed legal
  receipts and the expected project head, then performs only the append
  authorized by a live NC2.5 permit.
- Adds a durable SQLite outbox around the cross-system commit seam. The exact
  operation, intent, and evidence submission is idempotency-bound. A row still
  in `PREPARED` revalidates its engine binding and permit immediately before
  the first downstream call; a dead permit becomes `NOT_EXECUTED` without
  contacting OTCS. A row in `CALLING` or `AMBIGUOUS` replays the same
  project-scoped request only while its permit remains live. A dead permit
  moves the row to `RECONCILIATION_REQUIRED` without another OTCS call. A
  downstream commit that can no longer be finalized locally also enters
  explicit reconciliation instead of receiving a late authorization.
- Separates "nothing here can verify this chain" from "this chain does not
  verify" by the signer identity the envelope declares, not by the signer's
  Python type. Reopening a persisted chain under a signer whose algorithm or
  `key_id` differs now fails closed with `EVENT_SIGNER_REQUIRED`, where it
  previously reported a chain-integrity failure and so read a routine key
  rotation as a forged ledger. A signer declaring the same `key_id` with
  different key material is indistinguishable from a forger and continues to
  fail chain verification.
- Binds the opaque OTCS receipt digest into the local execution event, records a
  stale-head rejection as a failed execution without resource debit, rejects
  OTCS receipt fields that attempt to express admissibility, and exercises the
  complete state-machine suite against banking, document release, and OTCS.

## 0.0.8

- Request identity normalizes the case of the fields the schemas DECLARE as
  hashes, nested ones included, instead of every 64-hex string. Normalizing
  by shape had pulled opaque identifiers into the identity wherever a
  deployment used hex-shaped values: an idempotency key differing only in
  case produced one identity with two stored entries, so a single logical
  request could hold two reservations and be executed twice, and two
  different principals presenting one key replayed each other's permit past
  the authority check. The inventory is compared against the schemas by a
  regression case.
- A value of the wrong type stays inside the refusal vocabulary: a
  non-string timestamp is `INVALID_TIMESTAMP` and an unhashable outcome or
  evidence status is the declared code, where both escaped as bare Python
  exceptions and, over the wire, as unhandled faults.
- The wire contract declares the complete vocabulary a caller can receive as
  the `Error.code` enum, generated from the shipped source by
  `tools/build_error_code_enum.py` and held to the live scan by the package
  verifier; `503` is declared on every operation, `400` on the three
  parametric GET routes whose selector shape check answers it, and `200` on
  an exact re-issue of a grant. The conformance suite compares every status
  the adapter can emit on a route with what the route declares.
- The reference adapter answers any fault it does not classify as
  `503 INTERNAL_FAILURE` with no detail instead of raising out of the WSGI
  callable; anchors its routes so a trailing newline is no longer a second
  spelling of every path and refuses control characters before dispatch;
  no longer percent-decodes an already-decoded path, which had served the
  active connector for a `%73...` selector; bounds nesting depth before
  `json.loads` with `BODY_NESTING`; answers a missing `activated_by` as a
  body defect; and refuses unknown top-level keys in both request wrappers.
  The engine's shape helpers and its timestamp and integer checks quote a
  refused value back truncated, and the adapter bounds its own error details,
  so the length of an error response is no longer set by the request.
- Repeats are idempotent by state: revoking a revoked grant records no
  second event and a permit already invalidated keeps its first reason, an
  identical re-issue answers `200` with the same hash, and a grant whose
  `valid_until` is not after the trusted clock is refused at issue with
  `AUTHORITY_EXPIRED` while a wholly future window is still issued. A body
  without `idempotency_key` is the engine's form error rather than a header
  mismatch. An intent's binding must have the sealed binding's shape before
  anything is recorded (`INTENT_BINDING`); a well-formed binding naming
  another profile remains a refusal with an event.
- The permit's sealed `ttl_seconds` is its effective lifetime, capped by the
  grant and declaration expiries and rounded up to whole seconds, so
  `issued_at + ttl_seconds` equals `expires_at` to the second.
- `RESOURCE_LIMIT_MISSING` left the architect decision vocabulary: the
  declaration validator makes the branch unreachable, and the loss is
  acknowledged in the baseline with its reason. The baseline's regeneration
  guard now names a shrink of the architect and wire vocabularies as well as
  of the engine's.
- Every refusal code of `validate_profile`, of `validate_declaration` (two
  are unreachable from a declaration-only corruption and are named) and of
  the intent's shape guards is asserted by name - one row per code for the
  two validators, one or more rows per code for the intent's guards;
  unwitnessed codes fell from 215 to 113.
- The package verifier compares the acceptance report's full version to the
  package version, excludes the repository directory only at the root so a
  nested `.git` can no longer hide a shipped file, and holds the citation and
  changelog versions to the package version; the acceptance runner requires a
  bare `OK` from the three unittest steps so a silently skipped test is
  visible; and the failure-surface tool refuses to write a baseline with
  nothing to compare against unless the adoption is acknowledged.

## 0.0.7

- Declared the 29-code architect decision vocabulary and added a
  failure-surface ratchet whose every figure is a property of a named
  procedure over the exact bytes the baseline binds: two closed-world
  vocabularies kept apart (engine refusal codes and adapter wire codes), two
  emission-point quantities reported side by side (every site a refusal can
  leave from, and the subset whose code is a single static literal) with the
  dynamic gap enumerated site by site, refusal codes raised during an
  in-process run of the acceptance suites attributed by the constructing
  frame, and proof observed at runtime rather than parsed from test idioms: a
  code is witnessed only when a production-raised engine refusal reached test
  code that checked exactly that code, by an equality reaching the code object
  itself or by a regex matching this exception's rendering and no other code's,
  and a wire error's code never counts toward the engine's witnesses even where
  the two vocabularies overlap. Codes the adapter's translation site re-emits
  that belong to neither vocabulary are named rather than folded into the wire
  figure, with provenance taken from the constructing function rather than from
  set arithmetic. Every figure is published under the name of the procedure that
  produced it, and the step fails if a figure and a procedure entry do not pair.
  The committed baseline pins the unwitnessed set explicitly as a no-growth debt
  ratchet: regenerating it refuses to lose a witness, drop a code from the
  closed world, or grow the debt unless the reason is recorded in the baseline
  beside what was given up. The acceptance report states the figures rather than
  leaving them to be subtracted, and names them for what the procedures measure
  — codes constructed during the run, and raise sites rather than refusal sites.
- Bound the literal standalone and strict package-check totals in the README,
  acceptance report, and report generator to the verifier's declared check-ID
  sets, so a new check cannot leave a stale green count behind.
- Moved the role check out of every public method and into the two state
  decorators, so it runs before the state store is opened. It previously ran
  after the store had loaded and verified a snapshot, which meant that on a
  state-backed engine a caller supplying no role received an integrity code
  rather than a scope refusal, and could take the write lock and force a
  durable write. Each method now declares its required role on its decorator,
  and the suite reads that declaration rather than a hand-maintained map.
- Normalized SHA-256 hex case by shape when building the operator replay
  identity, matching the executor surface and the documented either-case wire
  rule; a resubmission differing only in hex case now replays instead of
  conflicting.
- Widened several checks from one member to their whole domain: the public
  surface is swept for the role requirement, for the ordering of that check
  against the integrity halt, and for the halt itself; the integrity guard is
  exercised on each of its three seals; grant revocation is asserted against
  more than one outstanding permit; permit expiry is asserted against each of
  its three bounds rather than only the one the fixtures make earliest; the
  commit-time window recomputation and the per-resource reservation rule are
  exercised on an action claiming two resources rather than one; and the wire
  scope sweep now also presents a scope that is a real role but not the
  route's, which an unknown scope cannot distinguish from no role at all.
- Bound the engine's declared roles to the roles the reference adapter mounts,
  pinned the set of operations with no mounted route, and required every route
  to reach a public engine operation.
- Pinned the dependency lock by hash and required it in CI with
  `--require-hashes`.
- Witnessed six more refusal codes: the evidence bundle's shape guards, the
  scope binding's coverage and range order, and both execution-time bounds
  of a permit.

## 0.0.6

- Halted the two permit-key custody operations on a local integrity failure,
  the last public operations that ran on an engine whose event chain no
  longer verified, and added a public-surface sweep for the halt mirroring
  the scope sweep.
- Released reserved structural capacity when a permit signing key is revoked:
  a permit signed under a revoked key can never commit, so both revocation
  surfaces now free their permits' reservations through one shared path
  instead of leaving key-revoked permits holding capacity until expiry.
- Normalized SHA-256 hex case by shape when building the execution replay
  identity, so a retry differing only in the case of the nested binding
  hashes replays instead of conflicting, matching the documented either-case
  wire rule.
- Added named safety mutations for the activation actor and for both custody
  scope checks.

## 0.0.5

- Required an explicit governance scope on the two permit-key custody
  operations (signer rotation and key revocation), closing the only two
  public operations that did not enforce the package's explicit-scope rule,
  and widened the scope test from two named methods to an introspected sweep
  of the whole public surface.
- Bound the recorded activation actor to the declaration's declared approval
  owner (`ACTIVATION_ACTOR_UNAUTHORIZED`), the same way grant issue and
  revocation pin their actors, with a regression proving a foreign activator
  is refused without appending an event.
- Stated both rules in the README, the runbook, and the specification's
  role table.

## 0.0.4

- Fixed the continuous-integration workflow to run the package's canonical
  acceptance command and the review-bundle build only, removing a step that
  required a test runner not among the pinned runtime dependencies.

## 0.0.3

Repository tooling only; no contract, engine, schema, or wire change.

- Added a continuous-integration workflow that runs the acceptance suite on
  pushes and pull requests targeting `main`.
- Added a security policy with a private reporting address and an explicit
  in-scope and out-of-scope statement.
- Added citation metadata.
- Added an opt-in adopters registry.
- Added this changelog and a repository section in the README.

## 0.0.2

- Added a required `provenance` field to the declaration's structural budget,
  coding the origin of the declared capacity with a published four-value
  instrument; validated on both the schema and engine surfaces and sealed by
  the declaration hash. The gate never reads it.
- Documented the three accounting registers and their limits, the
  single-channel committed-action budget, the fresh-budget-per-declaration
  reset, and the principal-authentication and environment-metadata boundary.
- Kept the operator-facing request hash and the architect decision on the
  submitted hash so the coarse operator surface no longer reveals the
  authorization stage, while the permit retains its resolved binding, and
  restored the architect permit-to-decision direction.
- Validated the submitted evidence bundle's shape and time before
  authorization, so a malformed or future-dated bundle no longer reveals the
  authorization stage through its error status.
- Captured and restored the process-local permit-signer registry around
  persisted operations, so a rotation or revocation whose persist fails leaves
  the active key unchanged.
- Constrained the execution-receipt resource-debit keys to identifiers,
  mirroring the intent and permit, and widened several tests from a single
  case to their defect class.

## 0.0.1

- Initial release: domain-neutral connection contract, standard-library
  reference engine and WSGI adapter, role-separated wire contract, JSON
  Schemas, two reference profiles with executable fixtures, and the acceptance
  and conformance suites.
