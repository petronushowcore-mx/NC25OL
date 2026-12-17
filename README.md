# NC25OL - Navigational Cybernetics 2.5 Open Ledger v01.13.02

**Explicit admission. Single-use permits. Recorded execution.**

<p align="center">
  <img src="assets/NC25OL-poster.gif" alt="NC25OL poster" width="400">
</p>

[![Acceptance](https://github.com/petronushowcore-mx/NC25OL/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/petronushowcore-mx/NC25OL/actions/workflows/ci.yml)
[![Python 3.11, 3.12 and 3.14](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.14-3776AB?logo=python&logoColor=white)](#getting-started)
[![Code licence MIT](https://img.shields.io/badge/Code-MIT-2563EB)](LICENSE)
[![Document licence CC BY 4.0](https://img.shields.io/badge/Documents-CC%20BY%204.0-7257C8)](LICENSE)

[Quickstart](#start-here) · [Spectrum candidate results](examples/spectrum_release/RESULT-v3.md) · [Runbook](UNIVERSAL-CONNECTION-RUNBOOK.md) · [Specification](NC25OL%20Specification%20v01.13.docx) · [Scope and limits](#boundary-of-the-claim) · [Licences](LICENSE)

NC25OL provides a domain-neutral connection contract for placing an execution
boundary in front of an external adapter while preserving the declared NC2.5
separation rules. The package includes a Python reference engine, a wire
contract, domain profiles and executable local examples.

```mermaid
flowchart LR
    D["Active declaration<br/>+ domain profile"] --> G["NC25OL evaluation"]
    I["Intent<br/>+ evidence"] --> G
    G -->|ALLOW| P["State-bound<br/>single-use permit"]
    G -->|REFUSAL or MANUAL_REVIEW| N["No execution authority"]
    P --> C["Executor commit<br/>with a valid permit"]
    C --> R["Execution receipt<br/>+ ledger event"]
```

Only `ALLOW` provides execution authority. The permit binds the exact intent
and state; the executor revalidates it before commit. Contract and integrity
errors halt separately from the three admission dispositions.

The package is universal at the protocol layer, not at the admission layer. It
standardizes objects, roles, hashes, state transitions, refusal behavior,
reservations, permits, receipts and the audit chain. Every domain must provide
an explicit profile declaring its action alphabet, effect classes, resources,
controls, evidence obligations and mapping witness.
The witness hash binds the witness to the `profile_id` and domain name of the
profile it witnesses, so a witness cannot be carried unchanged into another
profile; whether its mapping holds for a domain remains a review obligation.

| Reference profile | Included example |
|---|---|
| [Banking](profiles/banking/bank-profile.json) | A complete banking profile with declared actions, controls and resource limits. |
| [Document release](profiles/document-release/reference-connection.json) | A non-banking profile and a complete evaluate-to-commit fixture. |
| [OTCS registry](profiles/otcs/reference-connection.json) | A registry profile with an [OTCS append-port bridge](sdk/python/nc25_otcs_bridge.py); admissibility remains in NC25OL. |

> [!NOTE]
> This is a reference and conformance package. The local examples use synthetic
> authority; production identity, key custody, trusted time and downstream
> transaction boundaries remain deployment responsibilities. Read the
> [scope and limits](#boundary-of-the-claim) before adapting it to a live system.

## Start here

From the package root, Python 3.11, 3.12 or 3.14 and the standard library are
enough for this local demonstration:

```text
python -B examples/local_release/quickstart.py
python -B -m unittest discover -s examples/local_release -p "test_quickstart.py" -v
python -B examples/local_release/mutate_quickstart.py
```

The first command prints:

```text
ADMISSION=ALLOW EXECUTION_AUTHORIZED permit=issued
RELEASE=COMMITTED bytes=exact target=1/1
RECOVERY=EXACT_REPLAY events=unchanged target=1/1
REUSE=PERMIT_ALREADY_CONSUMED
UNKNOWN_AUTHORITY=REFUSAL AUTHORITY_UNKNOWN
LEDGER_CHAIN=verified
```

`ADMISSION` is the engine's permit for the exact intent. `RELEASE` means the
loopback document target stored the exact bytes and the Ledger recorded the
execution. `RECOVERY` reopens an already committed row: it returns the same
receipt, with the event list and target counts unchanged. `REUSE` is the
engine's refusal to issue the consumed permit again. `UNKNOWN_AUTHORITY` is a
separate engine decision for a new intent with no issued grant; it does not
exercise the gateway's HTTP-denial path. `LEDGER_CHAIN` verifies the local event
chain with this session's key. The commands use synthetic authority, an
authenticated loopback target and a fixed clock; they do not grant live
execution authority or test every crash-recovery state. For integration steps
and the full suite, continue with [Getting started](#getting-started) and the
[integration path](#integration-path).

---

## Task handoff example

The [task handoff example](examples/task_handoff/README.md) uses the SDK to delegate a content-bound capsule, commit its delivery, and return a result.

## Local document-release example

[The local example](examples/local_release/README.md) combines a synthetic OTCS
registration preview, an authenticated loopback document target and an exchange
of declaration conditions with a non-executable objection. It preserves separate
OTCS admission and Ledger authority, and includes refusal and recovery checks.
Its local credentials, fixed time and single-owner storage are explicit example
boundaries; no live witness or production service is connected.

## Local Spectrum observation example

[The Spectrum example](examples/spectrum_observation/README.md) collects pinned
finite-fixture observations of all thirteen Spectrum layers through the root
launcher `tectonica.py` and associates them with a Ledger registry context,
recording each layer's result separately. It preserves separate verdicts and
unmeasured properties, checks source and context changes, and refuses
substituted or repeated reports within the live session. It provides no
execution authority or deployment conformance proof.

## Local Spectrum source release

[The source-release example](examples/spectrum_release/README.md) packages the
committed source files of the pinned Spectrum root and all of its layers with a
finite-fixture observation, then releases the exact ZIP through the local document
gateway. Committed files with a listed image, video, PDF or ZIP suffix are
recorded in the manifest by path, mode, Git blob, size and SHA-256. Unknown
root gitlinks are named by path and commit. The
[all-layer v3 candidate results](examples/spectrum_release/RESULT-v3.md)
record the Linux aarch64 and Windows ARM64 runs. The
[historical v2 result](examples/spectrum_release/RESULT.md) covers the
earlier XIV/XV-only release. The example checks denial
before separate owner activation, exact target bytes and recovery without another
effect. Its authority and clock remain synthetic; no public upload is performed.

## Connection in one sentence

An authenticated connector submits an intent bound to an activated declaration
and domain profile; an independent evaluator returns either a short-lived,
single-use permit for that exact intent and state or a non-executable
disposition, and the executor may commit only through the valid permit.

## OTCS authority boundary

[OTCS](https://github.com/open-trust-commons/otcs-registry) is a separate
registry project. The NC25OL profile, bridge and reference examples in this
package are contributions by Maksim Barziankou (MxBv); OTCS retains its own
authorship and governance.

The OTCS bridge is built inside this ledger. The active NC2.5 profile and
declaration define the admissibility atmosphere, and this evaluator alone
returns `ALLOW`, `REFUSAL`, or `MANUAL_REVIEW`. OTCS supplies typed facts —
entry-content rights, Registry Operating Grant, consent, mark permission,
opaque RFC 8785 hashes, and the expected project head — but it cannot issue or
override `ALLOW`; an `allowed` field in an OTCS receipt is rejected.

The boundary is:

1. OTCS facts and current head become an NC2.5 intent plus evidence bundle.
2. The bridge adds a digest of the complete append operation to the submitted
   evidence. The ledger evaluates that submission and, only for `ALLOW`, the
   bridge persists the append request and its original admission snapshot.
3. Before execution or recovery, the bridge verifies the operation, intent and
   original evidence against the authenticated submitted decision in the durable
   engine, then checks their agreement under the bridge's intent and evidence
   rules. Every transition snapshot is checked again. Before a downstream call,
   the row must also belong to the current profile and declaration, with a live
   NC2.5 permit. A consumed permit in `PREPARED` requires reconciliation because the operation may already have reached OTCS. Other dead permits in this state produce `NOT_EXECUTED`. Recovery makes no new downstream call in either case.
4. OTCS performs a project-scoped idempotent compare-and-swap append.
5. The OTCS receipt digest is sealed into the local execution event in the
   engine's canonical uppercase form. The bridge carries every OTCS digest on
   the wire and in its stored receipt exactly as OTCS supplied it and compares
   digests without regard to case.
6. A stale head on the first call is recorded as failed execution with no
   debit; on a retry it goes to reconciliation (see below). A downstream
   commit that can no longer be finalized locally enters reconciliation; it is
   never converted into a late authorization.

Recovery does not re-drive a row whose permit has stopped being live. This
covers both `CALLING` and `AMBIGUOUS`, because neither state proves the request
ever left the machine: `CALLING` says a call was about to happen, and
`AMBIGUOUS` says only that something other than a definitive OTCS rejection
went wrong — a refused connection or a failed handshake lands there with
nothing sent. Re-driving either after expiry could therefore be a first
downstream effect under a dead permit, which is the boundary this package
exists to hold. Such a row is refused with `OTCS_PERMIT_NOT_LIVE_ON_RECOVERY`
and left `RECONCILIATION_REQUIRED` — not `NOT_EXECUTED`, because "nothing
happened" is not a fact this bridge can establish for either state; only a
human, or an OTCS read by key, can settle it. Refusing costs nothing that was
available anyway: a row with a dead permit cannot be finalized locally either
way, so the downstream call before that refusal buys a wasted replay at best.
While the permit is still live, an ambiguous retry does re-issue the same
request, and project-scoped OTCS idempotency replays the original receipt so no
second external effect occurs. Reconciliation is never converted into a new
admission decision.

That replay is a property the OTCS port must have, and its order matters. A
retry carries the original expected head, and the original call may already
have moved that head. A port that compares the head before it looks up the
idempotency key rejects the retry "before any effect" of the retry while the
first call's effect stands. The port contract therefore requires a known
project-scoped key to be answered with its original receipt before any head
comparison. The bridge does not rely on it: a definitive rejection of a retry,
from `CALLING` or `AMBIGUOUS`, is refused with
`OTCS_REJECTED_AFTER_PRIOR_CALL` and left `RECONCILIATION_REQUIRED`, never
recorded as a failed execution. Only a rejection of the first call is a failed
execution with no debit.

Recovery does not re-drive a call that is still in flight. The move into
`CALLING` records a lease in the outbox row: a random owner token and an expiry
at the engine clock plus `call_lease_seconds` (default 120, at most 900,
otherwise `OTCS_CALL_LEASE_SECONDS`). While the lease is live, `recover`
refuses the row with `OTCS_CALL_IN_FLIGHT` before the permit check, with no
downstream call and nothing written; only the read-only checks of the row's
binding run before it. A recovery takes over only an expired lease, which is
a worker that crashed mid-call; the worker that lost its lease then writes
nothing, records nothing in the engine and raises `OTCS_LEASE_LOST`. The
deployment carries four conditions:

- The lease must exceed the port's own call timeout. A call still running
  when its lease expires can be re-driven, and only the port's idempotent
  replay keeps that second call from being a second effect.
- Each worker judges expiry by its own engine clock, so clock skew between
  workers shortens or lengthens the lease.
- The lease is a plain outbox column, like the state it guards. No MAC covers
  it, and a writer of the outbox file can forge or clear it.
- A `CALLING` row written by an earlier version has no lease and counts as
  expired, so drain old workers before new ones run recovery. The constructor
  adds the two lease columns to an earlier outbox. The migration is one-way:
  an earlier version refuses the migrated table.

After a crash the row stays `CALLING` until its lease expires. A lease longer
than the permit's remaining lifetime therefore ends in
`RECONCILIATION_REQUIRED` instead of a resumed call.

The public `otcs-registry` repository does not provide this port. Its
governance-log append assigns its own event identifier and previous hash, has
no idempotency key and no expected-head comparison, and accepts lowercase
digests only. The bridge follows the separately distributed OTCS 0.2 candidate
used by the local example. Three further differences are recorded here so a
port author meets them deliberately. The bridge expects its own closed receipt
field set, not the Receipt and Decision wire formats OTCS specifies. It accepts
only the hash-profile label `RFC8785_SHA256`, while the OTCS canonical form
orders keys by code point and normalizes strings to NFC; the bridge never
recomputes an OTCS digest, so this concerns the label only. Receipt-signature
and inclusion-proof verification must finish inside the permit lifetime of at
most 900 seconds: anchoring that takes hours cannot, and a report finalized
after expiry is not debited. Finally, the entry-content rights, Registry
Operating Grant, consent and mark-permission receipts the profile requires are
not issued by OTCS at the time of writing (OTCS-0004 is in deliberation), so an
`ALLOW` of the OTCS profile rests on evidence produced elsewhere.

The admission snapshot stays local; OTCS receives only the existing four-field
append request. The reserved `NC25_OTCS_BRIDGE_OPERATION` evidence item records
which operation was submitted; it is not a rights grant. A resolver may still
resolve domain evidence according to the engine's policy. The check binds the
original submission to its decision, not the resolver's output to its input.

Rows created before this snapshot was introduced fail closed with
`OTCS_OUTBOX_ADMISSION`, including terminal rows. Reconcile them against the
original engine and downstream records before upgrading an active outbox; the
bridge never creates a replacement permit for a historical operation. This
binding trusts the durable engine and its authentication keys. It does not
provide a MAC over all outbox state or authenticate downstream receipts.

The local `authority_grant_id` remains the operational grant presented to the
NC2.5 engine. `OTCS_REGISTRY_OPERATING_GRANT` is a separate typed evidence
receipt. Conflating them would move the authority boundary and is invalid.

## Getting started

```text
python -m pip install --require-hashes -r requirements-lock.txt
python -B tests/run_acceptance.py
```

Install into a virtual environment made outside the package directory, or as
`.venv` or `venv` in its root: those two are left out of the package checks
and ignored by git. An environment under any other name inside the package is
read as package content and fails the package checks.

Acceptance first runs the mandatory local release examples and records their
result as `example_checks`. The expected terminal result for the eleven core
steps is `ACCEPTANCE_STEPS=11/11 PASS`, reported with
`PACKAGE_CHECKS=64/64` and `EXTERNAL_SOURCE_CHECKS=NOT_RUN`: the NC2.5 core is a
separate work and is not shipped here, so its five external-source checks do not
run. Those five checks compare a core file against the file name, SHA-256, byte
length, and line count recorded in `SOURCE-MANIFEST.json`; they do not interpret its
contents. The bound revision is not part of the public deposit under DOI
10.17605/OSF.IO/NHTC5, which carries an earlier revision of the core, so the
strict run is open to a holder of the bound file rather than to a reader of the
deposit. With that file in a directory named by `NC25_SOURCES_ROOT`, the run
reports `SOURCE_MODE=strict` and `PACKAGE_CHECKS=69/69`, which is the
configuration the shipped acceptance report records.

The failure-surface step publishes every figure under the name of the
procedure that produced it, re-derived from the sources and compared on every
run, never as a property of the engine in the abstract. What is mechanical is
the pairing of names: a figure without a procedure entry, or an entry without
a figure, fails the step. Whether a procedure's wording still describes the
code that computes it is maintained by hand and is not machine-checked.

The step keeps three closed-world vocabularies apart — engine refusal codes,
adapter wire codes, and the OTCS bridge's own refusal codes — and names, rather
than folds away, the codes the adapter's translation site re-emits that belong
to none of them — a code a test injected into
the engine and the adapter then carried onto the wire. Provenance there is the
constructing function, not set arithmetic, so a wire error merely built on the
adapter side is not counted as translated.

It reports two quantities side by side: every raise statement outside the
pinned validation helpers plus every pinned-helper call site, and the subset
whose emitted code is a single static literal. The gap is enumerated site by
site. These count raise sites rather than refusal sites — a few raise
`TypeError` and carry no contract code, and a bare `raise` passes on whatever
its handler caught, a database driver error included. Both are counted and
named precisely so that no raise goes unaccounted for.

Proof is recorded at runtime rather than parsed out of test source. A code
counts as witnessed only when a production-raised engine refusal reached test
code that checked exactly that code, by an equality reaching the code object
itself or by a regex matching this exception's rendering and no other code's;
a wire error's code never counts toward the engine's witnesses even where the
vocabularies overlap. Because no idiom list is consulted, a newly written test
in an observed form is covered the day it is written — but the observed forms
are bounded, and a check that converts the code first, as
`assertEqual(str(exc.code), CODE)` does, is not among them. Two further costs
are stated rather than implied: any passing equality in test code counts,
including bookkeeping that asserts nothing; and a regex admitting more than
one code of the closed world does not merely go uncredited, it fails this
step. Codes counted as constructed were built by engine or adapter code during
the run, which is not the same as having been raised.

The committed baseline pins the unwitnessed set as a no-growth debt ratchet,
and regenerating it cannot quietly give that up: a regeneration that loses a
witness, drops a code from the closed world, grows the debt, adds an emission
point whose code only a run can tell, or meets a published list whose direction
is not declared is refused unless the reason is recorded in the baseline
alongside what was given up. The
ratchet does not claim the remaining codes are complete, reachable, desirable,
or adequately tested.

Each surface declares its vocabulary where that surface's reader looks, and the
three places differ for a reason. The engine's codes are declared in the
contract its consumer reads: `Error.code` in the OpenAPI document, checked
against the live scan by a package check. That vocabulary is closed for what the
wire delivers, and the wire refuses a body nested past the limit before it parses,
and one carrying an integer longer than the parser's digit limit as it parses. Called
in-process, the engine trusts the shape of what it is handed: a list nested past
the limit in a resource claim, or an object whose own string conversion raises,
can leave it as a raw exception. It also takes no snapshot of what it is handed,
so an in-process caller must not modify the objects it passes during the call.
The bridge has no wire contract — it raises
in-process to a Python caller that imported it — so it declares
`OTCS_REFUSAL_CODES` in the module itself, beside the code that raises them,
with `OTCS_INTERNAL_ONLY_CODES` naming the subset no public path reaches; and it
copies what it is handed at its door, refusing a document nested past the limit,
so the engine is called from it only with plain, bounded data. The
committed baseline holds all three worlds and is what the ratchet compares
against. A fourth copy would be a second writer with no reader.

Explicit HMAC demonstration mode runs on the standard library alone. Working
mode requires the pinned `cryptography` wheel for its state witness. The HTTP adapter
requires pinned `jsonschema` and its date-time dependency to validate every POST body against the packaged
schemas before calling the engine; if the validator or schemas are unavailable,
it refuses the request with `SCHEMA_VALIDATION_UNAVAILABLE`. The acceptance
suite also uses `jsonschema`, `PyYAML` and `python-docx`: the specification
builder uses `python-docx`, and three regressions import the builder: the checks
of its archive normalizer, of the core anchor it prints and of its acceptance
table. Ed25519 signers fail closed when `cryptography` is absent.

To read the whole package as a single hash-bound file rather than by navigating
the tree, build the review bundle:

```text
python -B tools/build_review_bundle.py --output <path outside the package>
```

## Integration path

1. Read `NC25OL Specification v01.13.docx`.
2. Read `UNIVERSAL-CONNECTION-RUNBOOK.md`.
3. Select or create a profile under `profiles/`.
4. Complete a declaration using
   `core/schemas/connection-declaration.schema.json`.
5. Validate every inbound object against its JSON Schema, then run the engine's semantic validation. The reference adapter performs that schema check for each POST body, including the embedded profile and declaration on activation; other ingress paths must enforce the same boundary.
6. Integrate against `protocol/universal-connection.openapi.yaml`.
7. Run `python -B tests/run_acceptance.py` before considering production substitution.

The shipped JSON examples are deterministic fixtures anchored to
`FixedClock(datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc))`. Do not run
those fixtures with the default `SystemClock`: the example grant's window
closed on 2026-08-30, so a live-clock run activates the declaration and then
refuses to issue the grant at all, with `AUTHORITY_EXPIRED` (HTTP 400 over the
wire), before any intent is evaluated. The example declaration expires at
2027-07-27T00:00:00Z, as do the reference declarations of the document-release
and OTCS profiles; from that date a live-clock run is refused earlier, at
activation, with `DECLARATION_OUTSIDE_VALIDITY` (also HTTP 400). Production
declarations and grants must instead carry live validity intervals resolved
against trusted time.

## Package map

- `LICENSE` — CC BY 4.0 for the specification, MIT for the code and schemas.
- `SOURCE-MANIFEST.json` - byte-level anchor to the immutable NC2.5 core.
- `PACKAGE-MANIFEST.json` - exact SHA-256 and byte-length coverage of every shipped file except the manifest itself.
- `requirements-lock.txt` - pinned `jsonschema` for the HTTP adapter and
  acceptance suite, YAML and DOCX tooling, plus `cryptography` for working-mode
  witness identities and optional Ed25519 permit/event signatures.
- `core/nc25-core-crosswalk.json` — exact NC2.5 passages used by the package.
- `core/schemas/` — profile, declaration, runtime, and registry contracts.
- `protocol/universal-connection.openapi.yaml` — role-separated wire contract.
- `sdk/python/nc25_universal_ledger.py` — reference engine with protected working
  mode and an explicit demonstration mode. Ed25519 identities fail closed with
  `ED25519_UNAVAILABLE` when the pinned `cryptography` wheel is absent.
- `sdk/python/nc25_state_witness.py` and `STATE-WITNESS.md` — authenticated
  state commitments, durable recovery and the independent storage boundary.
- `sdk/python/nc25_universal_adapter.py` — reference WSGI HTTP adapter that enforces schema validation before the engine and the wire contract (scope, activation seal binding, idempotency, permit path binding, error mapping).
- `sdk/python/nc25_otcs_bridge.py` — permit-gated OTCS append bridge with a durable SQLite recovery outbox.
- `sdk/python/nc25ol_reader.py` — independent, fingerprint-pinned observer-export reader; [READING.md](READING.md) defines its format and limits.
- `tools/declaration_field_census.py` — schema-leaf inventory and generator of [DECLARATION-FIELDS.md](DECLARATION-FIELDS.md).
- `tools/spec_counts.py` — derives the declared suite counts used by the specification and report checks.
- `profiles/banking/` — the banking use case expressed as one profile.
- `profiles/document-release/` — a second executable reference profile.
- `profiles/otcs/` — the OTCS registry profile, typed operation, evidence, and receipt fixture.
- `examples/` — executable synthetic declaration, grant, intent, and evidence.
- `examples/local_release/` — local document release and declaration exchange,
  with component and integration checks and source mutations.
- `tests/test_otcs_bridge.py` — authority-boundary, idempotency, and crash-seam regressions.
- `tests/` — behavior, semantic contradiction, deliberate-break, contract
  conformance, contract regression, failure-surface ratchet, and package
  verification checks. The behavioral suite runs in full against the banking,
  document-release, and OTCS registry profiles. The task-handoff profile runs
  through its own unit tests, quickstart and mutations in the example checks.
- `tools/` — deterministic builders for the specification document, its review
  projection, the package manifest, the acceptance report, and the review
  bundle, plus the failure-surface ratchet.
- `UNIVERSAL-CONNECTION-RUNBOOK.md` — onboarding and operational sequence.
- `ACCEPTANCE-REPORT.md` — local verification status and production boundary.

## Mandatory properties

- Only `ALLOW` is executable.
- `REFUSAL` and `MANUAL_REVIEW` are non-executable. The disposition alphabet
  is exactly these three values, and every one is producible by the reference
  engine. Integrity failures and transport/schema availability faults halt as
  transport-level errors. Post-authorization resolver failures produce a
  recorded non-executable refusal without exposing that internal stage.
- Missing, ambiguous, conflicting, expired, revoked, or unverifiable input
  fails closed.
- The evaluator computes a binary conjunction:
  `structural_gate AND effect_gate`.

`effect_gate` is the effect-conditioned domain-resource admissibility gate. It validates the declared effect's resource claim against the active domain profile; it does not execute or simulate the external effect. The gate takes the claimed resources in ascending `resource_id` order and checks each one's claim rule, per-intent limit and window in turn, so when several fail, the first failure in that order is the recorded reason, the same in every run.
- Gate geometry, margins, sub-verdicts, reason vectors, and retained statistics
  never enter operator selection.

The operator `message_code` is fixed by disposition:
`ALLOW` -> `EXECUTION_AUTHORIZED`, `REFUSAL` -> `EXECUTION_DENIED`, and
`MANUAL_REVIEW` -> `HUMAN_REVIEW_REQUIRED`. It never identifies the failed
gate or limit. Whether
a request is executable is an unavoidable one-bit decision channel, and the
disposition itself takes three values; a production
adapter MUST rate-limit distinct probes per connector and alert on systematic
boundary-seeking sequences. The SDK exposes this closed set as the immutable
`PUBLIC_MESSAGE_CODES`; observer projection fails closed on any code outside it.
Read across time, the answers tell more than whether each request was
executable: debits against the structural budget are never restored within a
declaration while resource windows age out, so, other conditions unchanged, one
new request after `window_seconds` can tell a window refusal from a refusal by
the debited structural budget. Active reservations also count at the structural
gate and are freed when their permits expire or are invalidated, so a structural
refusal that they caused can give the same picture. An exact replay of a refused
request returns its original refusal without a new evaluation, so after a
refusal only a new request obtains a fresh evaluation; an exact replay of an
allowed request can still show the lifecycle state of its permit. The rate
limit and the alerting therefore cover
resubmissions as well as distinct probes, and window parameters must be treated
as known to the connector. Commit refusals reach the executor with their codes,
including `RESOURCE_WINDOW_LIMIT` and `STATE_ANCHOR_CHANGED`, which name a gate;
an integration that holds both the operator and the executor role, as the OTCS
bridge and the local gateway do, must not pass those codes back to the
connector. Resolvers run only after the authorization checks, so response time
can show how far a request got; a production evaluator must keep the
operator's response time independent of the stage that decided.
- The declaration retains `structural_budget.capacity`, the finite capacity
  of the committed-action channel. Every action whose effect class mutates
  external state must carry a positive structural cost
  (`EFFECTFUL_ACTION_ZERO_COST`); only a non-mutating action may be free. It carries no capacity-provenance field
  and does not attest how that capacity was established. The removed fields
  and their limits are listed in `DECLARATION-FIELDS.md`.
- A material profile or declaration change produces a new version and hash.
  The shipped profiles, declarations and crosswalk are synthetic reference
  fixtures and are rebound in place when the package changes them: their hashes
  change under the same version. The version rule binds approved production
  profiles and declarations.
- A permit is state-bound, reservation-bound, and debited at most once; its configured TTL cannot exceed 900 seconds, its expiry is capped by the authority grant and declaration, and the sealed `ttl_seconds` is that effective lifetime rounded up to whole seconds and never below one, so `issued_at + ttl_seconds` can exceed `expires_at` by less than one second and `expires_at` is the exact cutoff. After a successful commit, an exact retry of the same execution request returns the stored receipt without another event or debit, including after permit, grant, or declaration expiry or revocation; a changed retry conflicts. This read-only replay cannot authorize new work. A state-anchor mismatch invalidates the permit and releases its reservation, so returning to the old anchor cannot revive it. The engine compares the anchor the executor presents with the anchor sealed in the permit; it has no view of the downstream state and never retires an anchor after a commit, so two permits issued for one anchor can both commit and a state that returns to an earlier anchor passes. The anchor must therefore be a value that never recurs, such as the head of a hash chain, and the downstream compare-and-swap on that value is the load-bearing state check. Apart from the task-handoff example, the shipped integrations derive both sides of the comparison from one value, so `STATE_ANCHOR_CHANGED` cannot arise in them. A commit that reaches this comparison with a different anchor is refused with `STATE_ANCHOR_CHANGED`; an earlier check, such as permit expiry, can refuse it first with its own code. The task-handoff example presents its current task head when it builds a commit request, so a request it builds after another committed handoff has replaced that head is refused, with `STATE_ANCHOR_CHANGED` when the commit reaches the comparison. Event times and the receipt field `recorded_at` have one grammar: `YYYY-MM-DDTHH:MM:SSZ` when the microsecond is zero, otherwise `YYYY-MM-DDTHH:MM:SS.ffffffZ` with exactly six fraction digits; both forms are UTC, so compare parsed instants, not text. `intent_id` is not required to be unique: the idempotency key is the request identity, the same `intent_id` can be authorized and executed under different keys, and an evidence bundle binds to its intent only by that identifier. The reference engine restores its pre-call ledger, debit, permit, receipt, and replay state if an in-process exception interrupts commit, except for the four commit refusals that invalidate the permit on purpose (an `AUTHORITY_*` grant failure, `PERMIT_EXPIRED`, `STATE_ANCHOR_CHANGED`, and `RESOURCE_WINDOW_LIMIT`): they keep the invalidation, and a later commit with that permit is refused with the same code.
- Revocation before commit invalidates outstanding permits for the grant.
- After binding, authority, action, declared action-target pairing, effect, target, and scope authorization,
  structurally valid negative evidence (INVALID, REVOKED, or EXPIRED)
  yields a recorded pre-gate refusal; malformed submitted evidence remains a
  contract error with no business decision. Invalid authoritative resolver
  output instead produces a recorded generic refusal.
- Local evidence may be complete. The shared registry uses a closed projection
  with schema and connector identification, profile and declaration identifiers
  and versions, the core anchor, activation time, hashes, status, revocation
  and receipt roots. The `HASH_ONLY` policy label excludes raw intent and
  evidence bodies.
- Observer output is an out-of-band, non-mutating projection, uses the same
  disposition-bound public message codes as the operator surface, and is not
  an authority principal. The draft observer export is the exception to the
  shared codes: format `nc25ol-observer-export/v2` records a committed
  execution under the export-only code `EXECUTION_COMMITTED`, and each grant
  revocation and declaration supersession as a `GOVERNANCE` record
  (`AUTHORITY_REVOKED`, `DECLARATION_SUPERSEDED`); see [READING.md](READING.md).
  The reader still verifies v1 exports. A reader who keeps an earlier export
  can check that a later one of the same format extends it, which exposes a
  rolled-back or forked ledger as far as projected events reach. The export
  publishes each `intent_id`, revoked grant id and superseded declaration id
  as its `subject_ref`, so the registry minimization rule applies to those
  identifiers as well.

## Three records of different type

The package keeps three accumulators, and they are not interchangeable:

1. The hash-chained event ledger is an immutable append-only record of the
   declared event types, in order. Permit-state changes that append no event —
   a reservation expiry; a grant-validity invalidation at commit or evaluation
   replay; a state-anchor or window-limit invalidation at commit; an
   invalidation by permit signing-key revocation — are visible in permit state
   only, not in the chain. Key custody itself appends no event: the revoked key
   set is held in engine state, and signer rotation is process-local runtime
   configuration reflected only in the `key_id` of later permit signatures.
   The chain is genealogy, not load.
2. The structural budget is a monotone committed-action counter read by the
   gate: capacity spent on one declared channel, never restored within a
   declaration, and with the lineage registry not restored by a revision
   either.
3. The resource limits are sliding windows: committed amounts age out after
   `window_seconds`, so they are rate boundaries, not burden.

An immutable log is not by itself an account of structural load; it becomes
one only through a declared mapping from history into a burden quantity that
later decisions actually read (NC2.5 Probe II, DOI 10.17605/OSF.IO/7SQMY, H3).
Readers arriving from the NC2.5 corpus should not read `structural_budget` as
the core's structural burden: it is the committed-action channel only.

## Boundary of the claim

This is a reference and conformance package. It does not prove that an
arbitrary deployment belongs to an NC2.5 class, and it does not replace domain
policy, legal approval, identity infrastructure, a transactional system of
record, or independent deployment assurance.

The structural budget implements one accounting channel: committed actions. A
debit is recorded only when an execution commits; refusals, failed or aborted
commits, and standing load are not accounted, so the quantity is narrower than
the structural-pressure accounting defined by the NC2.5 core. A conformance
record over this channel does not determine how much continuation capacity
remains. The exact limits of counters and of conformance records are stated in
*A Counter Is Not a Burden* (DOI 10.17605/OSF.IO/TM7H6) and *A Certificate Is
Not a History* (DOI 10.17605/OSF.IO/YZF8S).

A declaration has a place in its connector's revision lineage
(`revision.revision_index`, `revision.predecessor_declaration_hash`,
`revision.revision_budget`). Working mode requires one protected bundle for every
declaration of the connector. It stores the lineage with all declaration states
and confirms each changed bundle with an independent monotonic witness. A second
genesis, a reset local registry and a genuine older copy are refused against that
witness. The identity and witness configuration must remain outside rollback rights.

`close_for_revision` closes the head for one named successor and records
`DECLARATION_SUPERSEDED` with its remaining capacity less active reservations,
whose permits may still commit there. The successor activates as the next index
under the same finite revision budget, with at most that carried capacity.
A superseded declaration admits no new grant or evaluation. Execution and revision
budgets remain separate (core v2.1, Theorem 59). Explicit demonstration mode retains
the older optional `DeclarationLineage`; without independent protection a new
registry or cold rollback can restore capacity. See [State witness](STATE-WITNESS.md)
for provisioning, recovery and the exact trust boundary. Resource windows are rate boundaries and are not
carried: a successor starts with empty windows.

The protocol mechanics are reusable only for domains that can be expressed by
the declared contract: a closed action alphabet, declared effect classes,
boolean control results, non-negative integer resource claims, typed evidence,
and the supplied role-separated runtime. If a domain cannot be represented
without weakening those constraints, create a new reviewed schema version; do
not force-fit it into this one.

The engine does not authenticate the calling principal. `actor_scope` is a
role, not an identity; the requesting subject is `intent.requester_id`, a value
inside the submitted bytes; and a permit is a single-use bearer capability that
any executor-scoped caller holding it may commit. The engine binds authority to
`requester_id` and to the permit, not to the transport. Two consequences follow
for a deployment that places more than one subject behind a single connector.
First, `requester_id` must be bound to the authenticated workload identity
(mTLS or equivalent) at ingress, so one subject cannot submit another's request:
the idempotency store returns a stored `ALLOW`, and its live permit, to any
caller that presents the same key and the same request identity - the intent
and the submitted evidence bundle, canonically hashed with the schema-declared
hash fields case-normalized, so a retry differing only in key order or hash
case replays and one with a different evidence bundle conflicts - and the
consumed-permit replay returns a stored receipt on executor role alone. Second,
permit handles must be protected as capabilities between co-tenant subjects.
Both are the responsibility of the production identity and transport layer,
which this reference engine does not provide.

The reference adapter reads `X-Workload-Scope` as its role convention; it is not
authentication. Production ingress must derive that role and `requester_id`
from verified workload identity and must not trust a caller-selected header.
Identifier, version, hash and role arguments in the direct Python API must be
native `str` values, so a string subclass cannot override actor comparison.
Idempotency keys share one namespace per engine/connector, including across
requesters: a different request using an existing key conflicts. Integrators
must allocate keys uniquely across all subjects sharing that connector.

The declaration does not encode permitted runtime environments. The reference
engine has no trusted runtime environment input and cannot bind execution to
one; production identity and transport layers must enforce that boundary
outside this package.

The Python engine defaults to working mode. Startup requires an existing
`ProtectedStateStore` and a pinned `state_witness`. A full authenticated bundle
contains permit consumption, debit, receipts, replay state, reservations, event
chains, revocations and the connector's revision lineage. Reads verify a fresh
signed witness head; writes first commit a local pending bundle, then an independent
compare-and-swap, then local promotion. After interruption the exact pending
operation is recovered or execution stops. No missing-file or new-genesis fallback
exists. A cold rollback is refused even when the event chain did not change.

This guarantee assumes the witness, its keys and its administrative identity are
outside local rollback authority, and that whoever can write the local store cannot
use the state MAC key (the engine's `signing_key`). A holder of that key can store any
bundle, an older one included, as a pending update that the engine itself then commits
to the witness: the witness orders commitments, it does not judge their content. The
ledger runtime always holds that key, so the guarantee is against storage rollback by
parties other than the runtime and its key custodians. Rolling both stores back defeats it. The witness
stores commitments rather than a backup of state. Full recovery therefore needs a
matching local copy. See [State witness](STATE-WITNESS.md).

The synthetic examples explicitly select `runtime_mode="demonstration"`. In that
mode the earlier in-memory default and optional SQLite WAL store remain available.
That store authenticates bytes and serializes writers, but has no independent
cold-rollback protection. Its warm process checks and retained observer exports
are partial evidence, not a substitute for the working-mode witness.

Its re-entrant process lock serializes state changes only inside one engine
instance. Its integrity guard deliberately verifies the full event chain on
every public operation, which preserves tamper detection but makes a long
append history unsuitable for a production hot path. Production requires
bank- or enterprise-managed identity, mTLS, asymmetric KMS/HSM signatures,
durable transactional idempotency, receipt replay, and reservations,
append-only or WORM retention with an indexed verification strategy, trusted
time, and atomic downstream commit. A report of a downstream `COMMITTED` effect
that fails current permit, grant, declaration or window checks creates no
`EXECUTION_RECORDED` event and no debit. Its submitted `committed_at` does not
restore expired authority. The integrator must retain the external receipt
and reconcile such an effect outside this reference ledger; rejection does
not establish that the external effect never happened.

The reference engine validates contract shape, identifier coverage, hashes,
and the declared `VALID` status. It does not authenticate the system behind an
evidence URI. Both untrusted-ingress surfaces have injectable authoritative
derivation: when `evidence_resolver` is supplied, connector status claims are
ignored, and when `control_resolver` is supplied, the derived prerequisite,
hard-block, manual-review, and ambiguity results replace the connector's
declared flags as gate inputs. A
canonical hash of the submitted intent and evidence bundle resolves exact
idempotency before authorization or external resolution. After binding,
authority, action-target, and scope checks pass, the resolver outputs are
validated, bound into the permit's own request hash, and used by the gate;
the operator result and the architect decision carry the submitted request
hash instead, so the hash a caller receives reveals nothing about the gate
stage. Resolver exceptions, malformed authoritative output and future-dated resolved
evidence produce a recorded `REFUSAL`/`EXECUTION_DENIED` on both surfaces,
consume the submitted idempotency key and preserve the submitted request hash.
The architect decision names `AUTHORITATIVE_RESOLUTION_FAILED`; the operator
receives no resolver-stage code. A connector cannot fall back to its own
claims by breaking a resolver. Fixing a resolver requires a new request key;
an exact retry preserves the original refusal. Without the resolvers, `evaluate_intent` gates on the declared
intent flags and remains the explicit internal post-resolution boundary.
Production must wire both resolvers to approved authoritative systems inside
an independent evaluator. Resolver wiring is, like the permit-signer verifier
registry, process-local runtime configuration: it is not part of the persisted
snapshot, and every process sharing a `state_path` must be constructed with
the same resolver configuration. A stored `ALLOW` — whether replayed through
the idempotency store or committed through its outstanding permit — is
authoritative for the resolver state at issuance; its freshness window is
bounded by the permit's sealed effective lifetime and never exceeds 900 seconds.

The `signature` in the architect response is a versioned detached envelope
with `version`, `algorithm`, `key_id`, and `signature` fields, produced by a
pluggable permit signer. The reference default is `HmacDetachedSigner`
(HMAC-SHA256, hex signature); `Ed25519DetachedSigner` is a drop-in asymmetric
signer through the same protocol (base64 signature bytes), and its envelope
verifies independently from the published public key. Verification routes by
`key_id`: `rotate_permit_signer` makes a new key active while permits signed
under retired keys stay verifiable, and `revoke_permit_key` makes a revoked
key's permits fail executor and architect verification with
`PERMIT_KEY_REVOKED`. An operator replay of a permit that was still live
instead returns the coarse `REFUSAL`/`EXECUTION_DENIED` without exposing the
policy reason; a consumed or expired permit keeps answering
`PERMIT_ALREADY_CONSUMED` or `PERMIT_EXPIRED`. Both custody operations are
governance-scoped: like every public operation they demand an explicit
`actor_scope`, and refuse without `nc25.governance`. An envelope naming a key the
engine never held, failing the cryptographic check, or carrying a wrong field
set fails closed as an integrity violation. Revocation is permanent and, with
a `state_path`, durable: the revoked key set is part of the persisted
snapshot, a revoked `key_id` can never be rotated back in, and restoring
state whose revoked set names the active signer fails loudly with
`STATE_REVOKED_ACTIVE_KEY` instead of silently resurrecting the key. Normal
restart retains revocations from the current authenticated snapshot; working mode also refuses a genuine older snapshot against the independent
witness described above. Demonstration mode does not provide that guarantee. The verifier registry itself is, like the event signer, process-local runtime
configuration (keys are not persisted in SQLite): a restored process must
replay its `rotate_permit_signer` sequence before permits signed under
retired non-revoked keys verify again; until then they fail closed with
`PERMIT_KEY_UNKNOWN`. The append-only event chain carries the same envelope
shape by default (`HmacDetachedSigner` under key id `ledger-hmac`) and
through any custom `event_signer`, so independent chain verifiers see one
signature contract across permits and events. Production still requires
reviewed KMS/HSM custody with rotation and revocation evidence and
independent verification. The reference HMAC default reuses the constructor
signing key for permits, events and stored-state authentication; their key IDs
and envelope metadata do not provide cryptographic key separation. It is not
a production key-separation design.
When reopening a `state_path` whose event chain contains Ed25519 envelopes, the
caller must provide an `event_signer` capable of verifying the persisted
algorithm and `key_id`; signer configuration and private keys are deliberately
not stored in SQLite. Omitting the verifier, or supplying one that declares
both an algorithm and a `key_id` and differs from the persisted envelope in
either, fails closed with `EVENT_SIGNER_REQUIRED`. The `EventSigner` protocol
requires only `sign` and `verify`, so a signer that does not declare both cannot be
compared against the envelope at all; for such a signer the mismatch is not
distinguished and reaches the caller as a chain verdict. A signer declaring the
same `key_id` with different key material likewise cannot be told apart from a
forged chain and so fails full-chain integrity verification. The event chain
verifies under one event `key_id` from genesis, and there is no rotation for
the event signer: replacing the event key starts a new chain and therefore a
new state, so a compromised event key cannot be retired inside an existing
history.

The synthetic signing key in the fixtures is public test data, not a
credential.

## Contract validation and bounded failure policy

`failure_posture` is a required profile mirror of protocol-fixed outcomes:
`missing_required_data` is always `REFUSAL`, and `ambiguity` is always
`MANUAL_REVIEW`. Neither the profile nor the declaration can select an
alternative disposition.

Integrity failures remain raised hard errors because a compromised seal or
ledger cannot safely author a new disposition. "Halt" has two meanings here:
a call ends with a transport-level error, or an instance stops. The reference
provides the second only for a profile-seal, declaration-seal or event-chain
failure. A permit-hash or permit-signature failure refuses only the call that
meets it: later calls proceed and the chain records nothing, so stopping the
instance is a production duty. This reference has no
downstream caller and no independent rule-conflict detector, so
`integrity_failure`, `downstream_unavailable`, and `rule_conflict` are not
decorative configuration fields. A production extension may add a reviewed
runtime branch and a new schema version when one of those conditions becomes
an executable contract surface.

The engine is a semantic validator, not a JSON Schema implementation. Every
profile, declaration, and runtime message must pass its matching schema in
`core/schemas/` at ingress before the engine is called. The reference adapter
enforces this for POST bodies and fails closed when `jsonschema` or its date-time checker is absent.
The schema gate enforces string bounds and format keywords; the engine then
checks identifier coverage, hashes, ordering, state, and cross-object semantics.
The shipped conformance suite uses `Draft202012Validator` with `FormatChecker`
and carries negative probes proving that malformed `date-time` values and
overlong strings are rejected. If its optional libraries are absent, the parts
that need them report `NOT_RUN` and the run exits non-zero; it is never reported
as a pass.

## Validate a profile

From the package root:

```text
python -B -c "import sys; sys.path.insert(0, 'sdk/python'); from nc25_universal_ledger import load_json, validate_profile; validate_profile(load_json(sys.argv[1])); print('PROFILE_VALID')" profiles/banking/bank-profile.json
```

`python -B tests/verify_package.py` always verifies the self-contained package.
When `NC25_SOURCES_ROOT` points to a directory holding the immutable NC2.5
core at the relative path declared in `SOURCE-MANIFEST.json`, it additionally
performs a strict byte-level check of that core. Without it, the verifier also
looks two directories above the package root for the core at the manifest's
relative path and, finding it there, runs the same checks in source mode
`auto`; with no core in either place the external check is reported as
`NOT_RUN`. It is never reported as passed unless a core was actually verified.

## Repository

- `.github/workflows/ci.yml` records each cell's interpreter and runs the
  acceptance suite and the review-bundle build, adapter schema-ingress checks
  and mutations, independent-reader
  JSON-refusal mutations, plus local example checks and source mutations, on pushes to
  `main` and `release/**`, and on pull requests targeting
  `main` or `release/**`; the badge above reports
  its status. It runs the standalone configuration only: `NC25_SOURCES_ROOT` is
  not set there, so the external-source binding to the NC2.5 core reports
  `NOT_RUN` in CI and is exercised locally instead. The workflow file is
  itself manifest-bound, deliberately: how the package checks itself is part
  of what ships, so a fork that changes it rebuilds the manifest with one
  command rather than shipping an unbound file.
- `SECURITY.md` states what is in and out of scope and how to report a
  vulnerability privately.
- `CITATION.cff` provides citation metadata; GitHub renders a "Cite this
  repository" action from it.
- `CHANGELOG.md` records what changed in each version.
- `ADOPTERS.md` is an opt-in registry; the package collects nothing
  automatically and never phones home, so listing is a voluntary pull request.

These repository files are hash-bound in `PACKAGE-MANIFEST.json` and versioned
with the package like the other documents, but they carry no part of the
connection contract: a change to them is a repository change, not a contract
change.

## Authorship and licence

Maksim Barziankou (MxBv), The Urgrund Laboratheory.

Core anchor: Navigational Cybernetics 2.5 v3.0, identified by the file name and
SHA-256 recorded in `SOURCE-MANIFEST.json`. The core line carries DOI
10.17605/OSF.IO/NHTC5.

The specification and the documents listed under that heading in `LICENSE`
are licensed CC BY 4.0. The reference engine, schemas, protocol contract,
profiles, fixtures, tests and `examples/` directory are licensed MIT. See
`LICENSE` for the exact split and the attribution string. The
NC2.5 core is a separate work and is not distributed with this package.

## Source-root resolution

Package verification resolves the package root as `Path(__file__).resolve().parent.parent`. It does not search upward from the current working directory, so invocation location cannot redirect verification to a sibling tree.

## Temporal causality

The trusted engine clock is authoritative. `intent.received_at`, `evidence_bundle.collected_at`, and `authority_revocation.revoked_at` may not be more than five seconds ahead of trusted processing time. `execution_request.committed_at` may not be more than five seconds ahead of commit time or more than five seconds before the permit's trusted `issued_at`; accounting still uses trusted commit time. The submitted `committed_at` is not stored: the receipt and the event carry the trusted commit time, and the submitted value survives only inside the execution-request hash. For a COMMITTED outcome, Ledger records the executor-supplied downstream receipt hash. Establishing when the physical effect occurred requires verified downstream evidence that records and authenticates the effect timestamp.

Wire SHA-256 inputs use exactly 64 hexadecimal characters in either case; the engine normalizes comparisons and emits canonical uppercase values. On
`POST /v1/executor/permits/{permit_hash}:consume`, the path hash MUST equal the
body's `execution_request.permit_hash`. The reference adapter passes the path
value as `route_permit_hash` to `commit_execution`; mismatch fails with
`EXECUTION_PERMIT_MISMATCH` before permit lookup, replay, consumption, or debit.

## Resource-window boundary

Committed usage is the sum of every committed debit timestamped at or after `now - window_seconds`; the window has no upper cut. While the engine clock does not step backwards, that is the closed interval `[now - window_seconds, now]`. A debit timestamped exactly at the lower boundary still counts; it ages out only after the boundary has passed. If the clock steps backwards, a debit timestamped after the new `now` still counts, so the step can only add to the sum: it may refuse a request early, and it never admits one that the closed interval would refuse.

## Registry revocation semantics

Registry `status` is the declaration lifecycle state exposed here: `DRAFT`, `ACTIVE` or `SUPERSEDED`. Registry `revoked` is a connector-level alert that at least one grant revocation exists; it is neither a connector shutdown bit nor an authorization source. Exact grant validity remains local and is rechecked during evaluation and commit.

Registry lookup is selector-bound. `registry_record` requires the exact connector ID from `GET /v1/registry/connectors/{connector_id}`. A different or unknown selector fails with `CONNECTOR_NOT_FOUND` and maps to HTTP 404; it never returns the active connector under the requested route.

## Reproducible release evidence

The canonical acceptance command is `python -B tests/run_acceptance.py`; `python` must resolve to a supported interpreter. Supported versions are Python 3.11, 3.12 and 3.14 — the three the continuous-integration matrix runs on Linux x86_64 and ARM64, Windows x64, Windows on ARM and macOS ARM64; the dependency lock was generated on 3.12, and its hashes also cover the 3.14 wheels. On Windows on ARM the matrix uses an x64 interpreter under emulation, because the locked cryptography release publishes no win_arm64 wheel. The command blocks below use the equivalent Windows launcher form `py -3 -B`.

After any intentional package or specification change, rebuild the specification document first; its acceptance numbers and version are derived from the executable suites and `SOURCE-MANIFEST.json` at build time:

```text
py -3 -B tools/build_universal_specification.py
```

The builder fixes the ZIP member order, timestamps and host-system field, so the operating system that runs it does not change the document's bytes. A byte-identical rebuild still needs the locked dependencies and the same Python and zlib: the compressed streams are the interpreter's zlib output, and compressor identity across zlib implementations or versions is not promised. Under another zlib the DOCX bytes and SHA-256 can differ while every ZIP member keeps the size and SHA-256 listed in `DOCX-AUDIT-PROJECTION.md`.

Then regenerate the review projection directly from the shipped DOCX:

```text
py -3 -B tools/build_docx_audit_projection.py
```

`DOCX-AUDIT-PROJECTION.md` binds the DOCX SHA-256 and exposes its visible text, ZIP member hashes, relationships, content types, and core metadata in readable text. `test_contract_regressions.py` fails if that projection is stale; `tests/verify_package.py` fails if the projected acceptance numbers or version drift from the executable suites and the declared package version, or if the core anchor the projection prints drifts from `SOURCE-MANIFEST.json`.

If the change added, retired or newly witnessed a refusal code, regenerate the failure-surface baseline and the contract's `Error.code` enum, in that order; the baseline refuses to give up a witness or a code without an explicit reason, and the enum builder reads the same scan the package verifier holds the contract to:

```text
py -3 -B tools/build_package_manifest.py
py -3 -B tools/failure_surface.py --write-baseline
py -3 -B tools/build_error_code_enum.py
```

When suite membership changes, update the corresponding report counts from the declared suites before the first acceptance run. These edits and `--rebind-only` prepare a candidate; they do not certify it. The report is accepted only after the full run passes and the report is regenerated from its results.

Then rebuild the manifest and produce the machine evidence outside the package so it cannot silently enter the source manifest:

```text
py -3 -B tools/build_package_manifest.py
py -3 -B tools/build_acceptance_report.py --rebind-only
py -3 -B tools/build_package_manifest.py
py -3 -B tests/run_acceptance.py --json-output C:\tmp\nc25-acceptance.json
py -3 -B tools/build_acceptance_report.py --acceptance-json C:\tmp\nc25-acceptance.json --geometry-json C:\tmp\visual-geometry-report.json
py -3 -B tools/build_package_manifest.py
py -3 -B tests/run_acceptance.py
py -3 -B tools/build_review_bundle.py --output C:\tmp\REVIEW-BUNDLE.md
```

The preliminary rebind updates the report's byte references and marks the report PROVISIONAL. With a rebound report, a successful run with --json-output prints ACCEPTANCE_PROVISIONAL_STEPS=11/11 PASS. The ordinary acceptance command prints ACCEPTANCE_STEPS=11/11 PASS after the report has been regenerated and the package verified. Rebuild the manifest after each report update because the report itself is included. The final acceptance run must pass over the final bytes before the freeze. `visual-geometry-report.json` is produced outside the package by a headless LibreOffice render of the DOCX to PDF and page rasters followed by an automated geometry audit; the render tooling is deliberately not part of the package. The audit hashes the copy of the DOCX that was rendered, kept next to the rasters, and records it as `source_docx_sha256`; and the report generator refuses geometry that names no document or a document other than the one the acceptance run bound.

The acceptance report takes its date, gate counts, page count, geometry status,
hard findings, and warning count only from those machine-readable inputs.
The release operator generates both inputs in a controlled working directory
using the acceptance run and the geometry audit described above. The report
binds the results to the package and DOCX by digest. The origin of the two
input files depends on that controlled release procedure.
The review-bundle builder gathers the whole package into one hash-bound file, so it
can be read end to end without navigating the tree: it accepts only files bound
by `PACKAGE-MANIFEST.json`, adds the manifest itself to the bundle, rejects
stale hashes, and rejects output paths inside the package. Identical package
bytes produce identical bundle bytes and SHA-256.

## Note

OTCS is Chris Perkins's project. The bridge to it, the NC25OL profile and the
reference examples in this package were made by Maksim Barziankou (MxBv).
