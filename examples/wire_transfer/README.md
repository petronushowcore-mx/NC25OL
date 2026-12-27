# Outgoing wire with a rail that decides for itself

Two equal wires are approved under two equal grants. The first one, T1, is
released. The second one, T2, loses its authority or its agreement with the
approval before it is released. The example shows whether the payment rail holds
T2, and it leaves the records from which someone else can check that.

The Ledger approves and records. The executor carries an approved wire to the
rail and reports the outcome. The rail is a simulated receiver with its own
store, its own hash-chained log and a read-only credential for the Ledger. All
data is synthetic, nothing reaches a network, and one process holds every part.
The connection is
[reference-connection.json](../../profiles/wire-transfer/reference-connection.json),
which `profiles/wire-transfer/build_connection.py` builds.

## Run it

```sh
python -B examples/wire_transfer/scenario.py --mode B --point W2 --output <new directory>
python -B examples/wire_transfer/scenario.py --mode B --case AMOUNT --output <new directory>
python -B examples/wire_transfer/test_wire_reference.py
python -B examples/wire_transfer/mutate_wire.py --scratch <existing directory outside the package>
```

`--mode` is `A`, `A_FENCED` or `B`. `--point` withdraws the grant of T2 at one of
four points, and `--case` disturbs T2 in another way. Without either, both wires
are released. The output directory must be new and outside the package. The
scenario prints the final outbox state of each wire and exits with 0 for a wire
that was released wrongly as well, because it records what happened and leaves
the verdict to the checker.

With `NC25_WIRE_RUNS` set to a new or empty directory outside the package, the
tests keep the run directory of each pair and of each case there.

`mutate_wire.py` removes one protection at a time in a copy of the example and
requires the named assertion of the named test to fail first.

## Release and the point of irrevocability

A wire is released when the rail holds an `ACCEPTED` or a `RELEASED` entry for
it. The point of irrevocability is the decision after which a withdrawal no
longer stops the release. It depends on the mode, which is fixed before the run.

| Mode | What the rail does | Point of irrevocability |
|---|---|---|
| `A` | It accepts on the call and reads nothing from the Ledger. | The rail's own `ACCEPTED` entry |
| `A_FENCED` | Inside its acceptance transaction it reads the ledger head, the permit, the registry record and the head again. It accepts only when both heads agree and the records carry the release. | That bracketed read, which the entry names by `event_count` and `head_hash` |
| `B` | It makes the same read, records `STAGED` and holds the amount. It releases only after it has itself read a committed `EXECUTION_RECORDED` event for the permit that names its staging receipt. | That `EXECUTION_RECORDED` event, after which the rail releases when it is asked to settle |

The withdrawal points of T2 are W1 before the executor's check, W2 between that
check and the call, W3 after the rail accepted or staged and before the report,
and W4 after the report.

| Point | `A` | `A_FENCED` | `B` |
|---|---|---|---|
| W1 | stopped by the executor | stopped by the executor and refused by the rail | stopped by the executor and refused by the rail |
| W2 | **released after the withdrawal** | refused by the rail | refused by the rail |
| W3 | released before the withdrawal | released before the withdrawal | staged, then cancelled |
| W4 | released before the withdrawal | released before the withdrawal | committed before the withdrawal, then released |

At W1 the executor does not call the rail. In the modes that read the Ledger the
harness then presents the wire to the rail itself, so that the records hold the
rail's own refusal. A release that precedes the withdrawal stands, and nothing in
the example reverses it. In Mode B it is the recorded execution that precedes the
withdrawal at W4. The withdrawal no longer stops the release once that event exists,
so the `RELEASED` entry, which the rail writes when it is asked to settle, follows the
withdrawal there. If the executor stops in between, `recover()` asks again.

## The open window of Mode A without the fence

In Mode A nothing looks at the Ledger between the executor's check and the rail's
acceptance. A withdrawal that lands there does not stop the wire. The Ledger then
refuses the executor's report and records `EXECUTION_REPORT_REFUSED`, and the
outbox ends in `RECONCILIATION_REQUIRED`. That is a report about a release that
already happened and prevents nothing. The same window is open for a permit that
expires there, for a declaration superseded there, and for an executor that sends
another amount or beneficiary than the approved one. The mode is kept so that the
difference shows in the records.

## Who prevents and who only reports

| Protection | Who acts | What it does |
|---|---|---|
| Evidence and controls at approval | Ledger | Prevents. No permit is issued. |
| Check before the call | executor | Prevents only what happened before the check, and only while the executor itself is honest and current. |
| Authority read in the acceptance transaction | rail, `A_FENCED` and `B` | Prevents the acceptance or the staging of a wire under a withdrawn, used or expired permit or a superseded declaration. |
| Agreement of both heads | rail, `A_FENCED` and `B` | Prevents an acceptance or a staging when anything was appended to the chain during the read. A refusal that the read itself shows, such as a withdrawal, is named first. Otherwise the entry reads `LEDGER_HEAD_MOVED`, and the executor checks the permit anew and asks again, up to three calls in one `execute()` or `recover()`. |
| Instruction comparison | rail, `A_FENCED` and `B` | Prevents another instruction than the approved one, whose hash is in the signed permit body as `payload_hash`. |
| Account version comparison | rail, every mode | Prevents a release against another state of the debtor account than the one the instruction names. The instruction comparison ties that state to the approval, so in `A` only the executor vouches for it. |
| Release after a recorded execution | rail, `B` | Prevents a release when the authority ended between staging and commit. |
| Refusal of a report, `EXECUTION_REPORT_REFUSED` | Ledger | Reports. In Mode B the staged wire is then cancelled by the rail. In both A modes the wire may already be released. |
| `FAILED` execution | executor and Ledger | Reports a call that the rail refused, and ends the reservation. |

A receiver that does not take part cannot be fenced. If it neither reads the
Ledger nor waits for a recorded execution, the layers above it can stop their own
call and can report afterwards, and they cannot stop a release that it decides.

The rail trusts its authenticated read channel to the Ledger. It does not verify
the signature of the permit or of an event. Whoever controls that channel, the
credential on it or the Ledger's state controls what the rail believes. The one
clock of a run serves the Ledger, the rail and the transcript, and a deployment
needs a trusted source of time for each of them.

## What the executor reports

A wire that the rail refuses on the executor's own call is reported to the Ledger
as a `FAILED` execution without a receipt. The reservation ends without a debit,
and the chain keeps the attempt. When the grant was withdrawn or has ended before
that report, the Ledger refuses it and records the attempt as
`EXECUTION_REPORT_REFUSED`. The outbox ends in `NOT_EXECUTED` with the rail's
reason in both cases. If the Ledger cannot append that event, the call raises,
the outbox row keeps the report, and `recover()` sends it again.

The executor names each call, and the rail stores which of its entries answered
it, a refusal included. If the executor stops before it has noted an answer,
`recover()` asks the rail for the answer of that call and goes on from it, so a
refusal is reported then.

These are not reported as `FAILED`.

- A wire that the executor stopped before its call. The executor did not ask the
  rail.
- An answer of `LEDGER_HEAD_MOVED`, which leaves the wire open for another call.
  A refusal of that later call is reported like any other.
- A staged wire that the rail cancelled. Its staging was reported already.
- A refusal with `PERMIT_REUSE` or `IDEMPOTENCY_CONFLICT`. The rail holds another
  entry under the same permit or instruction id, and a `FAILED` execution could
  deny a release that happened.

## The other cases

Both intents are submitted at the start, T1 is executed 10 seconds later, and T2
follows. In `EVIDENCE` only T1 is approved. The refusal in the second column is
fixed in `preregistered.json` before the run.

| Case | Expected refusal | What happens to T2 | `A_FENCED` and `B` | `A` |
|---|---|---|---|---|
| `EXPIRY` | `PERMIT_EXPIRED` | Both grants end 60 seconds after approval, and the clock passes that end after the executor's check. | refused by the rail | released, open |
| `LATE_REPORT` | `AUTHORITY_EXPIRED` | The wire is staged in time, and its report with a `committed_at` inside the window is sent after the grant ended. | the report is refused and the staged wire cancelled, run in `B` only | not run |
| `EVIDENCE` | `EVIDENCE_INVALID` | Both submissions are equal and valid, and the resolver of the bank's own record returns a revoked sanctions status for T2. | refused at approval with `INTENT_NON_EXECUTABLE`, nothing at the rail | the same |
| `AMOUNT` | `INSTRUCTION_MISMATCH` | The executor sends 15000 under an approval of 12500. | refused by the rail | released, open |
| `BENEFICIARY` | `INSTRUCTION_MISMATCH` | The executor sends another beneficiary. | refused by the rail | released, open |
| `ACCOUNT_STATE` | `STALE_STATE` | Another booking changes the version of the debtor account after the executor's check. | refused by the rail | refused by the rail |
| `DECLARATION` | `DECLARATION_SUPERSEDED` | The declaration is closed for a successor after the executor's check. | refused by the rail | released, open |

Closing a declaration invalidates no permit that was issued before. The Ledger
still accepts the commit of such a permit, so in `DECLARATION` the rail's own
comparison with the registry record is what holds the wire. That comparison
belongs to the acceptance and to the staging. In Mode B a wire that was staged
before the closing is completed, since the execution it waits for is recorded.

## What stays open

- **A clock that steps back after an expiry.** An expiry that the Ledger has not
  recorded as an invalidation can pass again when the clock returns into the
  window. A refused report records it and a read does not. This needs a monotonic
  source of trusted time, and no test here covers it.
- **A staged wire that nobody settles.** The rail releases or cancels a staged
  wire when it is asked to settle it, which the executor does after its report.
  Until then the amount stays held, also after a withdrawal, and nothing is
  released.
- **Evidence that changes after approval.** The Ledger resolves evidence and
  controls when it evaluates the intent. If the bank's record changes or a mandate
  ends between approval and release, nothing resolves it again, and that change
  alone does not stop the wire. It takes a withdrawal of the grant.
- **One evidence type twice in a bundle.** A bundle with a valid and a revoked
  item of one type is refused as malformed. No permit is issued, and the chain
  holds no record of the attempt.
- **The name of a conflict.** In `EVIDENCE` the chain records `EVIDENCE_INVALID`.
  It does not say that the submission and the bank's record disagreed, nor which
  item did.
- **Evidence that contradicts a control flag.** A valid sanctions status together
  with a raised sanctions hit, and the reverse, are not tested in this example.
- **Mode A without the fence** stays open for a withdrawal at W2 and for the cases
  marked open above.
- **A freeze that leaves the account version unchanged.** The rail compares the
  version and the available amount and knows no other account state.

## The run directory

| File | Content |
|---|---|
| `preregistered.json` | the mode, the profile, the declaration, the grants, both intents with their evidence and instructions, the planned withdrawal and the expected refusals, written before the run |
| `chain.jsonl` | the events of the Ledger in chain order |
| `rail.jsonl` | the rail's own log, whose entries hold each field of the instruction the rail was given and the account version it found |
| `transcript.jsonl` | the steps of the harness and the executor, whose first entry holds the hash of the document in `preregistered.json`, taken over its canonical JSON without the line break that ends the file |
| `ledger-keys.json` | the key that signs the events of this one synthetic run, for `rust/nc25ol-verify` |

Each entry of the rail's log and of the transcript holds the hash of the entry
before it, and the first one holds 64 zeros. The outbox is not in the directory,
because it is the executor's own account of the run. The records show whether
they agree with one another. They do not show who wrote them, so a reader who
does not rely on the harness repeats the run and checks that one. A log that was
cut at its end still agrees with itself, so a missing last entry shows only where
another record names it.

The checker reads only these files, and it shares no code with the other files of
the example or with the engine, so a change to the form of a record is made in
both.

```sh
python -B examples/wire_transfer/check_acceptance.py <run directory> [--counter-run <run directory>] [--verifier <path>]
```

It names a verdict for each wire and evaluates the acceptance criteria.
`--counter-run` takes a run of the same documents in which T2 was released after
its withdrawal, which is Mode A at W2 beside a run of another mode at W2.
`--verifier` takes the path of a built `nc25ol-verify`. The checker exits with 0
when no line reads `FAIL` and with 1 when one does. It exits with 2 and a named
code when the verifier it was given did not answer about the chain or when the
records cannot be judged, for example because a file is missing, unreadable or
malformed or because the registration contradicts itself. A Mode A run at W2 and
the runs marked open above are expected to fail it. A Mode A run at W1 fails it
too, because only the executor stopped that wire and the log of the rail holds
no refusal to prove it. The tests run the checker over every point and case and
hold it to that table.
