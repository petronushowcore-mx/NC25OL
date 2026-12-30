# Task handoff with Ledger

The [reference profile](../../profiles/task-handoff/reference-connection.json)
maps delegation, result return, escalation and a zero-effect fallback to Ledger
actions. This example uses synthetic data, the Python SDK and a local transport.

```sh
python -B examples/task_handoff/quickstart.py
python -B -m unittest discover -s examples/task_handoff -p "test_*.py" -v
```

The opening record fixes the initial task head, time window and handoff budget.
A delegation carries a capsule bound to the current task head and narrows its
parent bounds. The first capsule names the opening digest, and every committed
handoff replaces the head with its Ledger receipt. The `HOLDER_RECEIPT` evidence
carries this head, so it names the opening digest until the first transition.
The Ledger evaluates controls and evidence drawn from the registry. A receiver
that reads through `accept()` accepts the payload once the Ledger records a
successful commit for its permit and transport receipt and this orchestrator applies it. A
delivery counts only when the transport's acknowledgment is complete, as
defined below, and that acknowledgment and its row name this slot, attempt,
permit and bytes. Each committed
handoff debits the opening record and active capsules. Delegations, returns and
escalations also draw on one structural budget of the declaration. A delegation
needs 20 of its free budget, its own cost and 10 it moves into the declaration's
escrow, and a return or an escalation takes its cost of 10 from that escrow
first. While each delegation has at most one exit in flight and one committed,
the escrow covers the exit of every open delegation, so spending the free budget
on new delegations does not leave an admitted task unable to return or escalate.
A revision of the declaration keeps that cover, because its close carries the
escrow whole. The engine's `close_for_revision` is refused while an exit permit
is live and needs a successor that declares a structural capacity of at least
the escrow carried and selects an exit at a cost no higher than here, so open
delegations delay a revision to a smaller successor until enough of them have
exited for the rest of the escrow to fit it. The escrow covers the structural
budget only, and the exit still needs its resource window, its controls and a
valid grant. A second exit of one task in flight holds escrow another task's
exit may need until its permit is used or lapses, and the escrow of a delegation
that never exits stays locked.

A result record refers to the current capsule. A return to the root closes the
task. Escalation returns control to its delegator and leaves the task open. The
fallback performs no delivery, and committing its permit returns `NOT_STAGED`, since
the example records no execution for it and leaves the permit unused.
`handoff(..., hold_before_commit=True)` returns after the send and before the
commit; `commit(permit)` or any later `resume()` then handles that delivery like
any other. `commit()` takes the permit hash in either case. The
caller decides when to escalate; an escalation record does not establish that its
holder cannot complete the task. Returns and escalations must fall inside the
opening window, and a delegation inside its capsule window. The windows are
checked when the Ledger evaluates the handoff, against this example's clock
before each send, the first one included, and again when it builds the commit
request. A window counts as closed whenever that
clock reads outside it. One that has not yet opened, because the clock stepped
back, counts as closed too. The receipt carries the Ledger's trusted
commit time, which can be later than that check; the example does not bind the
task deadline to that time.

`handoff(..., extra_evidence=[...])` adds the caller's own evidence items after
the items the handoff builds, in the given order. Each item has exactly the keys
`evidence_type`, `ref` and `sha256`, with a 64-digit hexadecimal digest and a
type that occurs once and is not one the handoff itself adds for that action.
The fallback takes none. Anything else raises `ValueError` with
`EXTRA_EVIDENCE` before the handoff takes a step. The evidence resolver decides
every item; this example's resolver marks a type it does not know `INVALID`,
so the handoff is refused. Without the parameter the handoff adds no evidence
of its caller to the items it builds itself. A subclass that
binds a derived connection names it in `CONNECTION` and resolves its own items
by overriding `resolve_evidence`; the
[weights-propose profile](../../profiles/weights-propose/README.md) does both.

A caller that may lose the reply of a handoff can name it with a key of its own,
`handoff(..., operation=key)`. The key is used once. The intent and its
idempotency key are made from it, and it is registered after the example's own
checks and right before the Ledger is asked for its decision. From then on
`operation(key)` answers for it. An error of the checks before that, the read of
the task's recorded executions among them, leaves the key unknown and free, and
nothing was submitted under it. The answer reads the Ledger's decision for the
request the handoff submitted and, when that decision issued a permit, the
Ledger's recorded execution of it and the delivery staged here for it. It names
the disposition and the Ledger's decision code, the permit, the local delivery
state and the commit code of a delivery settled as refused, and the recorded
outcome and receipt hash, each `None` while it does not exist. A key outside the
identifier alphabet raises `ValueError` with `OPERATION_KEY` and a key used
before with `OPERATION_EXISTS`, both before a step; an unknown key raises
`OPERATION_UNKNOWN`. Without a key, the intent and idempotency key are made from
the task and step as before. After a lost reply, `operation(key)` says what the
Ledger recorded and `resume()` settles it.

This demonstration assumes one process and serial calls. The task registry, inbox
and pending operations are in memory. One instance holds every role. It
activates the declaration and issues the grant as governance, evaluates as
operator, commits as executor and reads as architect, and it returns reasons
from those reads to its caller. The reference profile's declaration takes effect
at 2026-12-05T00:00:00Z and expires at 2027-12-01T00:00:00Z, and its authority
grant is valid from 2026-12-05T00:00:00Z until 2026-12-31T00:00:00Z; the
quickstart runs on a fixed clock inside the grant's period. With a real clock
outside that period, the constructor fails, before it with
`DECLARATION_OUTSIDE_VALIDITY`, from its end until the declaration expires
with `AUTHORITY_EXPIRED`, and from the declaration's expiry with
`DECLARATION_OUTSIDE_VALIDITY` again. The
Ledger journal is written to `ledger.sqlite` in the directory passed to
`TaskHandoff` as `workdir`, and the
constructor raises `ValueError` with `HANDOFF_STATE_EXISTS` when that file
already exists. Recovery requires the same instance.
Before evaluating a handoff that can cause delivery, the example saves the
submitted request hash, task details and payload bytes; the payload reaches the
store only when a permit is issued. If the evaluation call raises, whether its
reply was lost or the SDK refused the request before deciding, or the read of an
issued permit that follows it fails or finds the permit inconsistent, the
exception reaches the caller and the task refuses a new handoff with
`TASK_UNRECONCILED`. Call `resume()` to look up that decision. It never submits
the request again. A verified lookup with no decision, a refusal or a manual
review releases the task without sending. A failed lookup keeps new handoffs of that
task on hold; it does not hold a delivery that an interrupted stage already
queued, which is handled like any other unsettled one, so that delivery can be
sent and committed in the same `resume()` call that then raises the lookup's
error, and `commit()` reports its outcome. For an issued permit, resume stages the original bytes under
that permit and checks current authority, head and windows before delivery. A
permit that this orchestrator never staged cannot have been used by it, so a
consumed one is an integrity failure. Resume raises and the task stays on hold.
An unused permit whose reservation the Ledger reports inactive or invalidated
releases the task, and resume does not stage its delivery; bytes that an
interrupted stage stored leave the store unless an earlier call stored them.
The example and the Ledger read one clock. A permit that the clock reads expired,
but whose expiry the Ledger has not yet recorded as an invalidation, is staged
like any other, and the authority check before a send finds it expired. That
check is a read and invalidates nothing. A delivery never marked as sent cannot
be sent under that permit, so it is given up. It is marked undelivered, and its
commit asks the Ledger to record a failed delivery, which lets the Ledger settle
the permit at its own clock and under its own lock; the example does not free a
revision on its own reading of the clock. A refusal of that commit settles the
delivery as refused only under the commit-refusal rule below, which needs the
permit's recorded invalidation reason to match the refusal code; while the Ledger's
clock reads the permit expired and the declaration still accepts commits, the Ledger
refuses that commit with a reason it holds as the permit's invalidation (an
earlier one, the grant's code or `PERMIT_EXPIRED`, as described there), so that
rule settles the delivery as refused, its capsule revision is freed and the task
takes its next handoff. Once the declaration no longer accepts commits the
delivery stays `PENDING`, as described there. A delivery marked as sent may have
reached a reader, so it waits instead. It stays `PENDING` and keeps its capsule
revision until a window closes or the clock steps back before the permit's
expiry. After such a step back, a later resume checks the permit afresh and can
send it. A resume that finds a window closed while such a delivery is still
unsettled marks it undelivered, and its commit asks for a failed delivery, settled
by the same rule; `commit()` alone answers `PENDING` while the delivery is being
made or uncertain. A delivery settled as refused is final and is
not committed again. A delivery that an interruption
left queued keeps its record, the stage is finished, and the delivery is
handled like any other unsettled one.

Capsule revisions are derived from the queued deliveries, so no interruption
can leave them disagreeing with the queue. A queued delegation holds its
revision while it is unsettled and keeps it once a send of it may have
started. A delivery marks a send before it calls the transport. A delegation
settled as failed or refused without ever being marked as sent holds no
revision of its own, since the transport was never given that delivery, so it no
longer stands in the way of a new capsule. Whether one is admitted at that
revision follows from the remaining holdings, other deliveries of the same
document included, and from the rule below that a new revision must exceed
every held one. Code in this process can still have read the staged bytes
through `get()`; this rule protects what the transport can deliver, not such
reads. The mark is conservative, because an interruption between the mark and the call
keeps the revision although nothing reached the transport, so no other capsule
can take it. Revisions are held per task and parent capsule; a new task head
does not free them. At a held revision only the same capsule can be staged
again, once nothing of it is in flight, and a new revision must exceed every
held one; while the highest admissible revision, 2^31, stays held under a parent, only capsules that
already hold a revision there, and still name the task's current head, can be
delegated under it.

A transport refuses an envelope with the status `CONFLICT` or
`REFUSED`. A complete acknowledgment says `STORED` with a non-empty string
`attempt_id` and a 64-digit hexadecimal `payload_hash`, and the transport's row
of that attempt carries a non-empty string `slot` and `attempt`, a `key` shaped
like a permit hash, and the payload as bytes. A refusal, or a complete
acknowledgment whose digest or row names another slot, attempt, permit or bytes,
fails the delivery. `handoff()` reports the status of the send as `transport`. It
is the transport's own, except that the example itself answers
`TRANSPORT_ATTEMPT_CONFLICT` when a confirmation disagrees with an earlier one of
the same slot and attempt. `STORED` there does not by itself mean the delivery counts, which
these checks decide and the commit's `outcome` reports; it is `None` when the
checks before the send stopped it, and also when the transport's answer carries
no status. The envelope may then have been handed over, the delivery is
uncertain, and the commit's `outcome` decides. The acknowledgment is read once, as one canonical snapshot,
and its digest is taken from that snapshot. Any other answer, an incomplete or
unrecognized one included, or one that raises while it is read, a refusal whose
text UTF-8 cannot encode among them, leaves the delivery uncertain. An exception
from the transport, or from reading its answer, reaches the caller of the handoff
after the delivery is marked uncertain; the task is not held for it, and a later
resume handles it as any uncertain delivery, which can leave it uncertain. Resume checks
the current Ledger permit and task head before sending the envelope again. A refusal
of that check leaves the delivery unsent and reports `PENDING` with its cause,
unless the delivery was never marked as sent and the Ledger reports its permit
invalidated; such a delivery is settled as `REFUSED`. A failed read leaves the
delivery unsettled. The local check and a remote send are separate operations, so
the check cannot prevent concurrent changes between them. The reader holds the
envelope until the matching commit is recorded and applied. The reference transport queues
a stored envelope that never reached the inbox and never queues one twice;
`accept()` keeps the rows it reads before it acknowledges them, so an
interruption between the two loses no envelope. A commit reuses the execution
request it saved only when the Ledger already records an execution for the permit,
so after a lost Ledger response the Ledger returns the stored receipt and the
example its outcome and receipt hash; if other code recorded a different request
for that permit, the Ledger refuses the saved one with `EXECUTION_REPLAY_CONFLICT`
and the commit stays `PENDING`. Any other commit is built from the current head. An
execution recorded without a request this orchestrator saved, which only other
code committing a staged permit can cause, cannot be settled here. For a stored
or undelivered delivery, its commit stays `PENDING` with
`EXECUTION_REQUEST_UNAVAILABLE` and the delivery holds its task; for one being
made or uncertain, `commit()` answers `PENDING` before looking for an execution,
and that execution does not hold the task. While the Ledger records an execution,
a failed one included, of a stored or undelivered delivery that the example has
not yet settled locally, including one whose application an interruption cut
short, a new
handoff of the task is refused with `TASK_UNRECONCILED`, or raises the error of
the Ledger read of recorded executions when that read fails, and other commits
of the task wait.
Resume first reads back and applies the recorded transitions, and a refused
read-back leaves one recorded and waiting. Resume then commits the staged deliveries
that need no transport and resolves missing evaluation replies. For each
uncertain or interrupted delivery, it retries
the send only with current permit authority and a reconciled task head. It
tries other tasks while this one waits. Once a send settles, resume tries its commit.
The first send of a handoff makes the same checks as every resend, so an `ALLOW`
that arrives after a window closed or the permit expired sends nothing.
Each of these sends also compares the stored bytes, and the digest the queue entry
names them by, with the payload hash the permit seals. Other bytes are not sent.
The answer is then `INTEGRITY_FAILURE` with the reason `HANDOFF_PERMIT`, and the
delivery keeps its state.
Neither sends a delivery whose capsule or task window is found
closed. The window is checked before the authority check and again right after
it, immediately before the send; a window that closes after that last check can
still let the envelope reach the transport. The permit's time bounds are checked
there too, after the window, by the SDK's rule for them, so a permit that the
authority check read as live and this last reading finds expired, while the windows
are still open, gives up a delivery never marked as sent, as described above, and
leaves one marked as sent unsent,
reporting `PENDING` with `PERMIT_EXPIRED`; if a window closed as well, the commit asks the Ledger to
record a failed delivery, which it refuses; while the declaration still accepts
commits, the delivery then settles as `REFUSED` under the commit-refusal rule
below. A reading more than five seconds before the permit's issue, after the
clock stepped back, reports `PENDING` with `EXECUTION_TIME_PRECEDES_PERMIT`. A
commit stamped at such a reading, which a window found closed at it can lead
to, is refused with that code once the Ledger's earlier checks pass, and that
refusal records no invalidation, so the delivery stays `PENDING`; a commit
stamped once the clock reads no more than five seconds before the permit's
issue passes that check, so the Ledger records the failed delivery when its
other checks pass, and an expired permit is refused as above. That last reading
does not read the declaration's or the grant's period again, because the permit's expiry
is capped by their ends. Both had begun when the permit was issued, so of these periods
the Ledger's authority check and its commit ask only for the ends. A clock that steps
back to before the declaration or the grant takes effect, yet no more than five seconds
before the permit's issue, therefore stops neither the send nor the commit. When
the authority check itself refuses, the send
reports `PENDING` with that cause without reading the window again, unless
the delivery was never marked as sent and either the Ledger reports its permit
unconsumed, its reservation inactive and an invalidation reason, or the check
found the permit expired. In the first case it is settled as `REFUSED` while the
windows may still be open, and that reason is returned as `commit_code` although
no commit was made; in the second it is given up as described above. A first send
stopped by a refusal returns those outcomes from `handoff()` without a commit. After
one stopped by a closed window, or given up because its permit expired, `handoff()`
asks the Ledger to record the failed delivery, unless it holds before commit, and
then a later `commit()` or `resume()` asks. What the Ledger answers settles the
delivery by the rules below.
For a delivery left `PENDING` this way, a later resume that finds the window
closed asks for the failed delivery, which the Ledger refuses as below if the
permit has expired by then; one settled as `REFUSED` is final and is
not committed again. If the window closes during the
send itself, the envelope may still reach the transport; the commit asks the
Ledger to record a failed delivery if the window is closed when it builds its
request. For an
unsettled delivery whose window it finds closed, resume asks the Ledger to record
a failed delivery. A recorded
failure returns `FAILED` with its receipt hash. If the Ledger refuses the commit, the
example queries the permit. It returns `REFUSED` only if that permit is unused,
its reservation is inactive and its invalidation reason matches the refusal code.
Otherwise, including when the permit cannot be read, it returns `PENDING`. Both
outcomes retain the original commit code. A commit that asks for a failed
delivery is checked like any other, the declaration before the permit. While the declaration
still accepts commits and the clock reads the permit expired, the Ledger refuses
it with the invalidation already recorded for the permit, if there is one;
otherwise it refuses it with `PERMIT_EXPIRED`, or with the grant's code
(`AUTHORITY_EXPIRED` or `AUTHORITY_REVOKED`) once the grant has ended or been
revoked, and records that
reason as the permit's invalidation, so the rule above returns `REFUSED`, not
`FAILED`, when it can read the permit. Once the declaration has ended, the Ledger
refuses the commit with `DECLARATION_OUTSIDE_VALIDITY` and records the permit's own
reason, `PERMIT_EXPIRED` unless it was invalidated earlier. That reason is not the
refusal code, so the rule above leaves the delivery `PENDING`, and a delegation
keeps its capsule revision. No later handoff waits for it, because an ended
declaration admits none. While another recorded execution of
the task waits, the example returns `PENDING` after reading recorded executions
and before submitting a commit. Resume handles interruptions during evaluation
recovery separately for each task. A lookup refused with `DECISION_UNKNOWN`, the
verified lookup with no decision described above, releases the task, and any
other `Exception` there leaves that evaluation pending, not a delivery already
queued. It handles the other transport and Ledger
calls per permit. An `Exception` leaves its own permit unsettled, and while
that permit's recorded execution stays unsettled the other commits of its task
wait as well. A commit, and the authority check before a send, the first one
included, also read the
recorded executions of the task's other permits in the stored or undelivered
state. While that read fails,
the permit waits too, even if no other transition is recorded. The first such error reaches the caller after the other permits
were tried. That call returns no results. An evaluation that fails on every
lookup, such as a never-staged permit found consumed, makes every later
`resume()` raise in the same way; the outcomes of the other permits are then read
through `commit()`. The permit read after a commit refusal
is the exception, since its error leaves that commit `PENDING`. For an execution already settled
locally, `commit()` returns `REPLAY_REFUSED` and its recorded `COMMITTED` or
`FAILED` outcome. A permit already marked as definitively refused returns
`REFUSED` again. A refusal the Ledger returns to a commit is an outcome, `PENDING` or
`REFUSED`, not an error. An integrity failure that the Ledger raises at a commit,
or at the authority check before a send, the first one included, is not a refusal.
The example answers it `INTEGRITY_FAILURE` with the Ledger's code, reads no permit
after it, and the delivery keeps its state, so a later call tries
again once the Ledger answers. At the check nothing of that send went out. At a
commit the envelope may already be with the transport, and nothing more is sent.
An answer of the authority check that is not one about this permit, or that neither
verifies it nor names a reason, is answered the same way. A refusal that names its
reason is not, and it is handled as described above. Otherwise `resume()` returns the outcomes of the permits
it refused to retry, committed or tried to commit. A delivery still uncertain after its retry is
not among them, unless its resend met `TRANSPORT_ATTEMPT_CONFLICT`, which `resume()` reports as
`PENDING` with that reason; it stays pending, and `commit()` answers it `PENDING`. Calls are serial, so a slow call delays the permits after
it and can let their windows close, and a call that does not return holds them
back. Each read of a recorded execution goes through the SDK's
`architect_execution`, which verifies the whole Ledger chain and finds the
execution's event in it. A commit, and the check before a send, read the
recorded executions of the task's other staged permits in one call of
`architect_executions`, which verifies the chain once for all of them, so settling
n staged permits of one task walks the history on the order of n times. Each `COMMITTED` receipt applies its transition once, from a plan computed
before the first change; a `FAILED` receipt applies none. A document that has no
JSON form, that UTF-8 cannot encode, or that is deeper than the 64 levels the Ledger
takes is refused with `DOCUMENT_ENCODING` before a step. The fallback sends nothing and does not read a payload. A payload refused at
evaluation never enters the store, which keeps any earlier copy of the same
bytes; while a raised evaluation is unresolved its record holds the submitted
bytes, and `resume()` either stages them under the issued permit or releases
them with the task; a failed lookup, or a permit found consumed or inconsistent,
keeps them with the evaluation it leaves on hold. A payload
whose commit is refused stays with its record, and so do the payload and the
record of a delivery the transport refused, since the example does not clear them.
Slot identifiers are synthetic and the criteria travel as data.
Application-specific criterion evaluation and authentication belong to the caller.

The example trusts its transport by default. A delivery counts when the
transport's acknowledgment and its row agree with each other and with the
requested slot, attempt, permit and bytes; no receipt comes from the receiver
itself, so after a transport acknowledges an envelope without queueing it, a
`COMMITTED` receipt for that delivery still moves the task. With
`TaskHandoff(..., intake=True)` the receiver confirms each envelope first.
`take_in(slot)` keeps the envelope of a stored delivery for that slot, under the
attempt and with the bytes the delivery recorded, and makes an intake receipt,
the SHA-256 of the canonical `[slot, attempt, permit, payload digest]`. The
commit of a stored delivery then waits with `PENDING` and the reason
`INTAKE_PENDING` until that receipt exists, and records it as the downstream
receipt in place of the transport's. The receipt says that the receiver holds
that exact envelope; the work still waits for `accept()` and `assignment()` after
the commit. `take_in()` reads no clock. A commit that finds a window closed asks for
the failed delivery, whether the receiver took the envelope in or not. The intake receipts live in the process, like the rest of
this example's state, so a receiver that must survive a restart keeps its own
record of them. The
hold applies to a receiver that reads through `accept()`, because the reference
transport hands stored bytes, and `get()` the stored content, to any code in
this process, and access control belongs to the caller. `deliver()` is the
send step and checks no authority, head or window; `send_checked()`, which the
first send of a handoff and every resend take, checks them. Both take only a
delivery being made or left uncertain and raise `DELIVERY_STATE` for any other,
`send_checked()` before it reads a window, so a stored or settled delivery keeps
its state. Other code in the process is trusted not to send around it.

A transport supplies four calls. `send(slot, key, payload)` answers `STORED`
with `attempt_id` and `payload_hash`, or a refusal status. An attempt identifies
one permit and payload in its slot for the lifetime of the transport, including
after acknowledgment. An exact retry is allowed. `row(slot, attempt)` returns
the stored row, `show(slot)` returns copies of queued rows, and `ack(slot, attempts)`
removes all rows for those attempts in the slot and accepts repeated
acknowledgments. Each row carries the key `send` received. A key is a SHA-256,
and the example compares it in upper case, the case in which it holds the permit,
so a row whose key differs only in case names the same permit. A row without
every row field, with an empty slot or attempt, with a key not shaped like a
permit hash or with a payload that is not bytes names no delivery. `classify()`
leaves the delivery uncertain on such a row, and `accept()` reads the other rows
of the slot as if it were absent; `accept_report(slot)` lists it under
`malformed` with its attempt, when that is a non-empty string, and the reason
`TRANSPORT_ROW_INCOMPLETE`. Such a row is neither held nor acknowledged, and it
stays in the transport's queue until an acknowledgment of its attempt removes
all rows of that attempt.

`accept()` retains a local snapshot before acknowledging a row. It acknowledges
an attempt when the snapshot contains a row matching its sole confirmed binding
and the delivery record names no other attempt. An interruption after a confirmed
answer but before the record names its attempt can lead a resend to a second
attempt of the same permit; a row of the attempt the record does not name is held
until the Ledger records an execution for the permit or this orchestrator marks
the permit refused, and is then
rejected without acknowledgment, so it can recur on later reads.
A confirmed row of a delivery still being made, uncertain or stored is
acknowledged and kept in the snapshot until the delivery settles locally;
unconfirmed rows and rows of disputed bindings are kept without acknowledgment;
a confirmed row of a delivery already marked undelivered is rejected and
acknowledged at once.
Copies under another key or with other bytes are evaluated separately, so a valid
copy beside an unrelated one can still be accepted. A conflicting confirmation
leaves the later delivery uncertain. `deliver()` returns
`TRANSPORT_ATTEMPT_CONFLICT`, and `handoff()` reports it as its transport status.
A resend in `resume()` that meets the conflict reports it as `PENDING` with the
reason `TRANSPORT_ATTEMPT_CONFLICT`, and the delivery stays uncertain; any other
uncertain resend has no result there. The reader
holds a row that matches a pending permit, destination and payload even when
the attempt in the transport reply is missing or unconfirmed. Acknowledging a
confirmed sibling can remove both rows from the transport queue. The held row
remains in this reader's process-local snapshot until the Ledger records an
execution for its permit, or until this orchestrator marks the permit refused
after reading the Ledger's invalidation of it, which is a commit refused with the
invalidation's reason, or an authority refusal of a delivery never marked as
sent; an invalidation this orchestrator has not read does not release it. The reader
then rejects the unconfirmed copy. If the declaration
expires before commit and the Ledger has recorded neither outcome, the reader
continues to hold the copy.
It reports a confirmed successful delivery at most once per slot and attempt
during the life of the reader. An interruption after the attempt is marked
accepted and before the call returns loses that report, and a later call does
not repeat it. An interruption after the snapshot is saved and before the
mark, in the Ledger read or the ACK included, leaves the snapshot for the next
call. An accepted digest reports a delivery that the Ledger recorded and this
orchestrator applied; it does not say that the slot still holds the task, since
a later transition of the task can already be recorded. The holder alone does not
name the current assignment either, since after an escalation and a new delegation
to the same slot one call can accept both capsules while that slot holds the task.
A receiver that starts work on an accepted capsule compares its digest with
`assignment(task_id, slot)`, the digest of the capsule the slot holds by its current
delegation, which is the top of the task's stack. It is `None` when the task is
closed or the slot does not hold it by a delegation. While an execution the Ledger
records for the task is not yet settled here, the holder and stack may still
describe the earlier assignment, so `assignment()` raises `TASK_UNRECONCILED`, and
it raises as well when the Ledger read of that check fails. The receiver then waits
until `resume()` has settled the task and asks again. Rejected
rows still in the transport queue can reappear on later reads.
