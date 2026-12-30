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

## 01.13.04

Paired with Spectrum `v00.13.02` for the recorded source-release example, as 01.13.03 is.
Its exact Spectrum revision is `7c1be4c3645c9e3d07da9a310b6b3fad0cce283f`.

- OTCS bridge. After an accepted append, one reading of the clock that named no time or no
  zone sent the row to `RECONCILIATION_REQUIRED`, although a later recovery would have
  finished it. The engine's `CLOCK_VALUE` and `TIMEZONE_REQUIRED` now leave the row as it
  is. When two workers held one submission and its grant was withdrawn between their
  questions, the second answered `NOT_ADMISSIBLE`, also over an append that the first had
  already sent. When the first had finished meanwhile, or its permit had ended, the second got
  the engine's refusal of that permit. The row of the first now answers in each of these
  cases. A worker whose check of the permit outlasted its lease still made its call, although
  another worker could have taken the row over and made it too. It now sends nothing, and
  neither does one whose permit ended during that check.
- Clock. The engine, its event chain and the bridge read it in one way, where the chain and
  the bridge let the interpreter's own error out. A clock whose zone names no offset is
  refused with `TIMEZONE_REQUIRED`. The interpreter takes such a time for the local one of
  the computer, and the engine went on with it. A time at the edge of the calendar that has
  no form in UTC, and one whose zone cannot say its offset, are refused with `CLOCK_VALUE`.
  A time of a class of its own, such as one that counts nanoseconds, enters the records in the
  common form, and it is converted by the very offset that was checked. `utc_text` and
  `FixedClock` refuse the same values under the same names.
- State witness. The connection to each address of the witness, the TLS handshake, also the
  one behind a proxy, and the sending of the request had the client's whole `timeout` again
  each, so a refusal could come after several times that long. All of them now count into the
  one time that the answer has. The addresses of a name share it, so one that does not answer
  leaves time for the next. The system's lookup of the name counts too, but the client cannot
  end a lookup that hangs.
- Engine. A replay whose signature check outlasts the permit answers `PERMIT_EXPIRED` and no
  longer the stored ALLOW. A directory in the place of the state store or of the lineage
  registry is refused with `STATE_PATH` or `LINEAGE_PATH`, where the driver's error came
  out. The answer of a signing service that raises an error of its own when it is read is
  refused by the check that reads it. An event key that is retired already is not written to
  the registry again.
- Engine. A clock, a signer or a resolver that calls the engine back in the middle of a call
  can read it, and a change from there is refused with `ENGINE_CALL_NESTED`. The engine took
  such a change before, and the call around it went on with what it had read. A grant that a
  resolver withdrew still gave its permit. From a clock or an event signer the change could
  break the chain of events, and in working mode no process could open that store again. With
  a store in demonstration mode a read was enough to leave an executed permit unused. The
  bridge leaves a row as it is when the engine refuses its report for this reason.
- The standalone reader refuses a public key given as bytes with
  `PUBLIC_KEY_BYTES_INVALID`.
- Weights-propose profile. Code refuses a choice that the facts of the task do not allow,
  with `PROPOSAL_INFEASIBLE` and before the Ledger is asked, by the rules with which the
  training rows of the work were made. A task with a part left is no longer returned as
  done on the word of the model. The evidence resolver refuses a record whose facts do not
  allow its choice. The goal is one of the eleven words the models were trained on, `part`
  is `none` exactly when no parts are left, and other facts are refused with `TASK_FACTS`.
  README says how far the order of the menu and the form of writing change a choice.
- Lineage profile. An executor that was enabled and never answered held its step for good,
  and so did a plain assignment whose delivery nobody confirmed. The issuer can now give
  such an attempt up with `abandon_attempt`, and a successor may start. The journal keeps
  no clock, so how long to wait is the issuer's decision. A late result counts until the
  successor starts, and it is judged first, so that finished work is not done again. The
  start of a successor asks the reader of returns, and is refused with `RETURN_UNREAD` while
  the Ledger has one that the journal has not seen, and with `RETURN_READER_REQUIRED` in a
  journal without a reader. An assignment that was not sent when it was given up stays
  unsent. Give `bind_return_reader` the profile's `envelopes_held` beside the reader, and a
  return is stored before a successor starts or not at all.
  The successor of an attempt without a confirmed delivery no longer names its grant as the
  one it follows. The Ledger may never have seen that grant, and it refused such a successor
  with `GRANT_PREDECESSOR_UNOBSERVED`. The address of an envelope asks about the permit and
  the attempt directly before it stores the envelope. Before, it could store one under a
  permit that had ended while it waited for the lock of its index or for the courier's own
  record. A retry that is repeated after a choice was made beside it reads its evidence
  again.
- Lineage profile. A connector that stopped when an envelope was stored, and before it told
  the Ledger, left an assignment or a finished result that nobody could confirm any more. The
  next question about it makes the report now, as long as its permit lives. So a result that
  reached its address is judged before a successor starts. One that the Ledger records no
  more holds the successor up until its issuer has read the bytes with
  `take_unrecorded_return`, has stored them and has handed them in with the same call.
- Lineage profile. A criterion that called a writing method of the journal that asked it ended
  the transaction around it, and a result could be accepted after its successor had started.
  Such a call is refused now and changes nothing.
- Lineage profile, refusals. A damaged row of the journal, a runner's receipt that has no
  JSON form and a reader of returns that fails are refused by name, where the interpreter's
  own error came out. `bind_return_reader` answers `RETURN_READER_INVALID` where it raised
  `TypeError`. The journal takes no new record deeper than 64 levels. The depth depended on
  the stack of the process, so one could store what another could not read. What 01.13.03
  stored is still read. The verdict on a result that passed is kept while a required child is
  pending, so its criterion judges it once.
- Task-handoff example. A document deeper than 64 levels is refused with
  `DOCUMENT_ENCODING`, for the same reason.
- Outgoing-wire example. The checker compares the gate bit, the engaged flag and the message
  code that the decision of a permit repeats, and its limits say that only a control has to
  show the check of its executor before the call.
- Local release example. A request that has no JSON form is refused with `REQUEST_JSON`. The
  target answers a finished request with its receipt even when the deadline sent with it
  cannot be read. A name that is no ASCII text belongs to no document.
- Spectrum observation example. A Spectrum commit may have a trajectory observer, whose report
  follows the one of Crown 2. The collector requires that report from such a commit, holds it to
  the Crown 2 report above it and to its own word that it releases nothing, and keeps it whole.
  Later stages may follow the five that it reads. From a commit without the observer, such as
  `v00.13.02`, the report is refused. A launch may take 900 seconds, where 300 were allowed. A
  separator that a JSON report holds inside a text, such as the one of a paragraph, no longer ends
  its line. The README had said that every executed module of Delta E and Crown 2 gets a digest of
  its own, and it says now which do.
- Spectrum release example. The check of the archive holds each source file to the mode of
  its record and each file that the release writes itself to `100644`. A wrong mode is
  refused with `ARCHIVE_FILE_MODE`.
- Runbook. Section 9 says what an executor does that stopped after the effect and before its
  report or before it stored the receipt, so that finished work is confirmed and not done again.
  Section 5 says that the same grant can be issued at every start.
- LICENSE gives the model weights the attribution of the work they come from.
- CI. No step of the workflow or of acceptance ran the whole of `tests/test_reader.py`. It
  has a step now, and a test holds every shipped test, mutation driver and checker to a
  runner. On each system and interpreter the acceptance suite and the checks beside it run
  in two cells side by side, and in the second a step runs also after a failed one. A new
  step checks the bytes, the pins and the imports of the Lineage profile.
- The package verifier holds each `SHA256SUMS` of the package to the manifest, row by row. It refuses a
  citation that names another work in the place of the package, and a file of the
  noncommercial profile under the licence of another kind of file.
- Mutation drivers. On a Windows whose language is not English a driver could end with a
  decoding error where the planted defect had been noticed, because a system error of the
  child came in another code page. Every driver reads such words now, and a test asks it.
- The sample texts outside ASCII in the exchange tests and in the vectors of the Rust
  reader are English.
- README names two works of 2026 that stand close to this package and says where they
  differ from it.

## 01.13.03

Paired with Spectrum `v00.13.02` for the recorded source-release example, as 01.13.02 is.
Its exact Spectrum revision is `7c1be4c3645c9e3d07da9a310b6b3fad0cce283f`.

- Add the Lineage profile in `profiles/lineage`. Lineage stores task branches, attempts
  and result acceptance in SQLite. Its Ledger profile in `ledger_profile/` binds each
  assignment and each return of an attempt to a Ledger decision, its permit and its
  recorded execution, and delivers the payload through Coura. The profile reads a
  committed transition only through the public SDK, `architect_execution` and
  `submitted_request_hash`. An issued permit with no recorded execution keeps the branch
  waiting, and every other refusal, `PERMIT_UNKNOWN` and role and integrity failures
  among them, reaches the caller with the branch left open. Inside this package the
  profile takes the SDK from the package and checks each module against
  `PACKAGE-MANIFEST.json` before importing it. A separate copy of the profile uses
  `dependency-pins.json`, which pins this release's SDK modules by SHA-256 and Coura by
  commit and file digest, and `check_package.py` requires the two pin files to agree and,
  inside the package, to match the package manifest. CI runs the profile's scenarios on
  this tree's SDK and on the Coura commit the pins name. An assignment holds the structural
  budget of its return as escrow, so the declared capacity of 1000 stands for 50 assignments
  with their returns. The journal and the profile's attempt index wait up to thirty seconds
  for their locks and are then refused with `STORE_UNAVAILABLE` and
  `ATTEMPT_INDEX_UNAVAILABLE`. A criterion runs while the journal is held. The issuer of a
  step can withdraw its choice of an executor with `withdraw_activation` until the choice is
  enabled, and can then make another one. A late answer to a withdrawn choice enables
  nothing. Where an executor ran before, the new one is enabled only after the result of
  that one has failed its criterion.
- Add the optional weights-propose profile in `profiles/weights-propose`. A small trained
  model proposes the action and the recipient of a task handoff from the menu that the
  declaration, the grant and the task's state allow, and the Ledger decides whether that
  handoff happens. The proposal travels as a `MODEL_PROPOSAL` evidence item through the
  keyword-only `extra_evidence` of `TaskHandoff.handoff`, and without the parameter a
  handoff adds no evidence of its caller. The evidence resolver checks the
  record against the pinned `SHA256SUMS`, the menu and the facts, and does not run the
  model. The model's weights, configuration and vocabulary ship in the profile, and CI
  runs its tests and source mutations. The Ledger runs without this profile, and commercial
  use of the profile is not permitted. Its code is under the PolyForm Noncommercial License
  1.0.0, and its weights, data and README are under CC BY-NC 4.0.
- Add the outgoing-wire example in `examples/wire_transfer` with its connection in
  `profiles/wire-transfer`, derived from the banking profile. Two equal wires are approved,
  and the grant of one is withdrawn before the executor's check, between the check and the
  call, after the rail's answer or after the report. The simulated payment rail keeps its own
  hash-chained log and decides each release itself. With the fence it reads the ledger head,
  the permit, the registry record and the head again inside its acceptance transaction, and
  it refuses a wire whose permit is withdrawn, used or expired, whose amount or beneficiary
  is not the approved one, or whose declaration was superseded. In the staged mode it makes
  the same read before it stages a wire, and it releases a staged wire only after it has
  itself read the recorded execution of its permit. Without the fence the rail reads
  nothing, and the runs show the window that stays open between the last check and the
  release. `check_acceptance.py` judges a run from its records alone and shares no code with
  the engine or the rest of the example, and CI gives it the Rust reader for the signatures.
- The review bundle names binary model weights by size and SHA-256 and leaves their bytes
  out.
- Public SDK reads. `submitted_request_hash(intent, evidence_bundle)` gives the request
  hash that `evaluate_intent` gives the submission, and refuses a document nested past the
  limit as it does. `architect_execution(permit_hash)`
  reads a permit's recorded execution, its receipt and its ledger event, and the HTTP
  route `GET /v1/architect/executions/{permit_hash}` serves it, with 404
  `EXECUTION_UNKNOWN` for a permit without a recorded execution, one whose report was
  refused included.
  `architect_executions(permit_hashes)` reads the recorded executions of several permits
  under one lock and one verification of the chain, each as `architect_execution` reads
  one, with `None` for an issued permit without an execution. It is an in-process read and
  has no HTTP route. The task-handoff example takes the request hash and the recorded
  executions from these reads.
- Event key rotation. The event chain is signed by a key history that configuration
  passes in order (`event_signers`). `rotate_event_signer` appends `EVENT_SIGNER_ROTATED`,
  signed by the key in force and naming the next key, which signs the events after it up to
  and including the next rotation. The signing key is read from the chain on every restore,
  and a history without the named key refuses with `EVENT_SIGNER_REQUIRED`. The new key must
  verify its own probe signature (`EVENT_SIGNER_POSSESSION`), and no other key the engine
  holds may accept
  that signature, a key held only for verifying included (`EVENT_SIGNER_KEY_REUSED`). With a
  lineage registry the rotation records the
  retired `key_id` in the connector's lineage record before the event, and no later
  declaration of the connector, and no repeated activation of the same one, starts its chain
  under that key or rotates to it
  (`EVENT_SIGNER_RETIRED`). `event_signers` is any sequence of signers, a `str`, `bytes`
  or `bytearray` excepted, and is read once into a tuple; a value that is not such a
  sequence, a sequence that yields nothing, a history given beside `event_signer`, and a
  history of several keys in which one declares no identity or two share a `key_id` are
  refused with `EVENT_SIGNER_HISTORY`.
  README states the limits. The earlier README statement that the event signer has no
  rotation no longer holds.
- Structural escrow. A profile action may hold an amount of the structural budget in the
  declaration's escrow (`structural_escrow`) for the action that discharges the obligation it
  opens, which draws on it (`draws_on_escrow`). A holding action needs its cost and its
  escrow from the free budget, and a drawing action takes its cost from the escrow first.
  Holders and drawers mutate external state, the fallback does neither, and no action does
  both (`ESCROW_ACTION_NOT_EFFECTFUL`, `SAFE_FALLBACK_NOT_ZERO_EFFECT` and
  `ESCROW_HOLD_AND_DRAW`). Every hold and the cost of
  every drawing action are the same amount
  (`ESCROW_AMOUNT_MISMATCH`), and the profile and each declaration over its selected actions
  have holders if and only if they have drawers (`ESCROW_UNPAIRED`). The receipt's
  `structural_debit` stays the action's cost. State 2.2.0 records `structural_escrow`, and
  the loader reads the 2.1.0 and 2.0.0 formats as holding none. A restored live permit's
  action must be the profile's, at its cost. The lineage record gains `carried_escrow`,
  `effective_escrow` and `retired_event_key_ids`, and reads a 01.13.02 record as carrying
  none. `close_for_revision` carries the escrow apart from the free budget, and the successor
  never turns it into free budget. `DECLARATION_ACTIVATED` gains `structural_escrow` and
  `DECLARATION_SUPERSEDED` gains `carried_escrow`, even when they are zero, so every event
  after an activation hashes differently from 01.13.02 for the same inputs, and so do the
  receipts and any request bound to them. The task-handoff profile becomes 1.1.0, in which
  `TASK_DELEGATE` holds 10 and `RESULT_RETURN` and `TASK_ESCALATE` draw, and so does the
  weights-propose profile derived from it. Their binding hashes and the pinned quickstart
  request hashes change.
- A revision carries the escrow whole. `close_for_revision` takes the approved successor
  declaration as the keyword-only `successor_declaration`, and its profile as
  `successor_profile` when that is another one. It refuses with `REVISION_SUCCESSOR_HASH`
  documents that do not hash to the names given for them, and a declaration that names
  another profile without that profile. It needs the documents whenever escrow is
  carried. It refuses with `REVISION_ESCROW_IN_FLIGHT` while a permit of an action that
  draws on the escrow is live, and with `REVISION_ESCROW_NOT_COVERED` unless the successor
  declares a structural capacity of at least the escrow carried and selects an action that
  draws on the escrow at a cost no higher than here. Each open obligation thus keeps the
  budget of one discharge, and a smaller successor gives up free budget only. Open
  obligations therefore delay a revision to a successor that could not discharge them, and a
  live discharge permit must commit, expire or be invalidated first. The escrow of a live
  holding permit is carried too, and if that permit ends without a commit its amount stays
  locked in the successor, as does the rest of a hold whose discharge costs less there. Every
  later close has to carry a locked amount as well. A close that carries no escrow needs no
  declaration. One that is given a declaration holds it to the declaration contract, to its
  place as the next revision of the connector and to an end that is still ahead, because a
  close is final. The hash and the core anchor of the declaration are checked before the
  registry is asked. The hash of its profile and the other checks run inside the registry's
  close, through the keyword-only `before_write` of `close_with_carry`, after the registry's
  own refusals and before it writes, so a close they refuse leaves the predecessor the open
  head and its record unchanged.
  The contract's `Error.code` enum lists both escrow codes.
- Window usage across a revision. A revision no longer empties the resource windows.
  `close_for_revision` carries, for each resource the predecessor limits, its commitments
  at their instants, the usage it took itself and the claims of its live permits at their
  `expires_at`, and the successor counts them in its own windows (state 2.2.0
  `carried_resources`). At most 64 entries of a resource are carried. Past that number the
  entries of one instant are added together, and then older ones merge forward. The lineage
  record gains `carried_usage` and `effective_usage` and reads a 01.13.02 record as
  carrying none. `admit_with_carry` and `close_with_carry` return the usage, and the
  earlier methods keep their returns. `DECLARATION_SUPERSEDED` and a successor's
  `DECLARATION_ACTIVATED` record, for each resource, the amount and the hash of the entries
  (`carried_window_usage`), and a genesis activation records none. A usage whose sum the
  chain cannot write, a number of more than 4300 digits by default, is refused with
  `CANONICAL_JSON_INVALID` before the lineage record is written. README states the
  limits, among them that a resource the successor does not limit is left behind. The
  README sentence that windows start empty in a successor no longer holds.
- Every failing check of a refusal at the gate. The architect's decision of a refusal taken
  at the gate lists every check that failed, each with the resource it concerns
  (`failed_checks`), the structural gate first when it failed. `message_code` stays the
  first of them. A claim set that differs from the action's resources stops the reading, a
  claim that breaks its resource's claim rule ends that resource's checks, and the window
  of a resource whose per-intent limit failed is read with the most that limit admits, so a
  window refusal is listed only where a lawful claim of that resource would meet it too.
  The operator result, an ALLOW and a refusal before the gate carry no list, and a refusal
  recorded before this release carries none. Restore holds a stored list to the form the
  gate writes. The `INTENT_NON_EXECUTABLE` event of such a refusal gains the list, so its
  hash differs from 01.13.02 for the same inputs. The OpenAPI architect decision admits the
  optional `failed_checks`.
- The permit body seals the payload hash of its intent as `payload_hash`, in upper case, so
  an executor can compare it with the document it is about to send. Every permit hash and
  every event from `PERMIT_ISSUED` on therefore differs from 01.13.02 for the same inputs. A
  permit 01.13.02 issued has no such field, and it restores and commits here under its own
  hash. The task-handoff example compares the sealed hash with the document when it reads
  the permit of an evaluation, and with the stored bytes before the first send and every
  resend. It sends no other document and names `HANDOFF_PERMIT` as the reason.
- Caller documents. `evaluate_intent`, `issue_grant`, `revoke_grant`, `close_for_revision`,
  `commit_execution`, the engine's constructor and `close_with_carry` of the lineage registry
  each work on one native copy of the document they are given, so an object that answers a
  second read differently cannot be checked with one value and hashed or stored with another.
  The copy goes by the real type of each object, not by the class the object reports, and an
  object that is not JSON does not enter it. An object that only answers like a mapping is
  refused by the code of the place it stands in. The output of a control resolver is read
  once as well. A field name or a value of a `str` subclass that a field's own check admits
  is refused with the code of the document's fields, for example `INTENT_FIELDS`, and in the
  output of a control resolver it makes the decision `AUTHORITATIVE_RESOLUTION_FAILED`. The
  evidence reference of an activation must be a native `str`, and so must the key id given to
  `revoke_permit_key`, which otherwise answers `PERMIT_KEY_NOT_REGISTERED`, and the permit
  lifetime of the constructor must be a native `int` (`PERMIT_TTL`). The calls of the
  lineage registry that admit, close or require a head, or retire an event key, refuse with
  `LINEAGE_SHAPE` an identifier, a hash or a number that is absent or is not a native `str` or
  `int`, a connector identifier or a hash that is not well formed, and a write of a record that
  the registry would not read back. They take a hash in either case and store it in upper case.
  Only the predecessor hash and the event key id of an admission may be absent. A document
  nested past
  the limit is refused with `NESTING_DEPTH_EXCEEDED` before its other
  checks. Plain JSON values are treated as before.
- An activation whose evidence reference the chain cannot record, a text with a lone surrogate
  for example, is refused before the lineage registry is written. In 01.13.02 the registry had
  then opened the connector's lineage with that declaration, and a corrected declaration was
  refused with `REVISION_LINEAGE_EXISTS`.
- A lower-case `z` at the end of a time is read as UTC, as the schemas admit it. It was
  refused with `INVALID_TIMESTAMP`. A `z` in any other place is read as before. An integer
  that Python does not print, one of more than 4300 digits by default, is refused with the
  code of its field where the field's own check refuses it, where a bare `ValueError` left
  the call, and with `CANONICAL_JSON_INVALID` otherwise.
- An Ed25519 signature has one base64 text. The last character carries bits that a decoder
  drops, so sixteen texts gave the same bytes, and the engine and the export reader now refuse
  the other fifteen. The reader names `SIGNATURE_BYTES_INVALID`. An export whose key identifier
  holds half of a surrogate pair is refused by the reader with `CANONICAL_JSON_INVALID`, where
  it named `HEAD_SIGNATURE_INVALID`.
- HTTP adapter. A body that names a field twice is refused with `BODY_JSON`, where the last
  value counted. `Content-Length` holds ASCII digits alone, where a sign, an underscore or a
  space around the number was read too, and a body shorter than its declared length is refused
  with `BODY_LENGTH`, where it was taken as it came. An array of names with an item of another
  type is refused in linear time, where the comparison of its items could hold the adapter for
  minutes. The `approval_evidence_ref` of an activation holds 1 to 500 characters, as that of
  a grant does, where only the engine refused an empty one and nothing bounded its length. An
  answer without content carries no `Content-Length` of the adapter, where it named a length of
  zero.
- A field name that begins with a metadata prefix, such as `is`, `has` or `uses`, no longer
  reads as a credential because its letters run together. `is_sh_key` was refused with
  `SECRET_FIELD_FORBIDDEN`, since it was read as `sshkey`.
- Working mode. An answer of the witness that breaks off, follows another protocol, nests
  past the parser's limit or has not arrived whole within the client's `timeout` is
  `WITNESS_UNAVAILABLE`, and one that cannot be read as a signed head is `WITNESS_RESPONSE`.
  Both are integrity failures. Some of these answers left the call as raw exceptions before,
  and others as a refusal of the contract, which moved an OTCS row to
  `RECONCILIATION_REQUIRED`. Before, the timeout held for each read of the socket, so an
  answer that came piece by piece had no limit. A process waits up to 30 seconds for the
  lock of the local protected store, where it waited 5. A store that stays locked, is
  missing or meets a failing disk is `PROTECTED_STATE_UNAVAILABLE`, a lock lost after the
  pending bundle was written included, and a file that is no database is
  `PROTECTED_STATE_INTEGRITY`. Before, a disk that failed during a read had the second code
  and a file that is no database the first. An interrupt during the wait for the lock
  releases the store at once. An activation or a close whose event is refused, by its signer
  for example, leaves the lineage unchanged, where the lineage kept the change without the
  event. The new key rotation leaves it unchanged in the same way. An event is recorded only
  under a signature that the chain verifies. Under any other the call is refused with
  `LEDGER_CHAIN_FAILURE` and can be made again, where one such signature closed the
  connector for good. A refused execution report keeps its own refusal then, and the next
  report of that outcome records it. A permit is issued only under a signature that its
  execution accepts, made with the key in force. Any other answer of the permit signer is
  refused with `PERMIT_SIGNATURE_ENVELOPE`, `PERMIT_KEY_UNKNOWN` or
  `PERMIT_SIGNATURE_FAILURE`, and the call can be made again. Before, the operator read
  `ALLOW` for a permit that nobody could use, and an envelope of another form closed the
  state for good.
  `ProtectedStateStore.create` answers a failure with
  `PROTECTED_STATE_UNAVAILABLE` and takes its own file away, where a raw error left the call
  and the file stayed. The reference witness service ends a connection that sends nothing
  for ten seconds. An address of the witness that names no host or no port a connection can
  have, or that holds a space, a control character, a backslash, user information or a
  percent escape, is refused with `WITNESS_ENDPOINT` when the client is made. Before, most of
  them failed at the first call, some with a raw error.
- OTCS bridge. A call takes a row into `CALLING` only from the state it has judged, and a
  row that another worker has moved in between is refused with `OTCS_OUTBOX_CONFLICT` before
  anything is sent. Before, a recovery that had read the row as `PREPARED` could repeat a
  call that another worker had already made and record the rejection of that repeat as a
  failed execution. A row that another worker finished first is answered as it stands.
  Before, an append that OTCS had accepted could then end as `LOCAL_FAILED` and be answered
  as `DOWNSTREAM_REJECTED`. The bridge asks about the permit again after the row has moved
  into `CALLING` and before the append, and it sends nothing when the permit has ended
  meanwhile. Before, the wait for the outbox could carry the call past that end. The lease
  begins under the write lock of the outbox and is counted from the clock's reading there or
  from the end of the permit, whichever is earlier. Before, the wait for that lock shortened
  it, and one reading far ahead held the row for as long. A worker whose clock reads more
  than five seconds before the permit was issued sends nothing and is refused with the new
  code `OTCS_CLOCK_BEFORE_PERMIT`. A report is stamped no earlier than the permit it reports
  on. A worker whose clock reads more than five seconds before a stored report leaves the
  row for a later recovery, where the row ended in `RECONCILIATION_REQUIRED`.
- A clock that reads before the grant or the declaration of an issued permit began no longer
  ends that permit. Both had begun when the permit was issued, so of their periods a commit
  and the check before a send ask only for the ends, and a repeated evaluation asks the
  grant in the same way. A revoked grant still stops all three, and a superseded declaration
  still stops the check and the evaluation. Before, such a reading before the grant's start
  ended the permit for good with `AUTHORITY_NOT_YET_VALID`, and one before the declaration's
  start refused the commit with `DECLARATION_OUTSIDE_VALIDITY`. Both moved an OTCS row with a
  stored append to `RECONCILIATION_REQUIRED`.
- Lineage registry of the demonstration mode. A process waits up to 30 seconds for the lock
  of a `DeclarationLineage` file, where it waited 5, and a file that is no database, or
  whose table is not the registry's, is refused with `LINEAGE_SHAPE`, where a raw `sqlite3`
  error left the call. A lock that outlasts the wait still raises the driver's own error.
- The core anchor names DOI 10.17605/OSF.IO/69XJV, the deposit of core 3.0, in place of
  10.17605/OSF.IO/NHTC5, which holds the earlier public revision 2.1. The bound file and its
  SHA-256 are the same. The deposit does not hold that file, so the file name, byte length,
  line count and SHA-256 identify the bound revision. Every shipped profile and declaration
  hash therefore changes. A state that 01.13.02 activated still opens
  with its own profile and declaration, which name the earlier DOI for the same file. It keeps
  deciding and its live permits commit, and its registry record names that DOI too. States
  that 01.09.04 and 01.13.01 activated open in the same way. A declaration that names the
  earlier DOI is not activated anew. The engine refuses it with `CORE_ANCHOR_MISMATCH`, the
  HTTP adapter with `BODY_SCHEMA`, and `close_for_revision` refuses a successor document that
  names it. The one exception is a declaration the connector's lineage already names, as the
  successor of a recorded close or as its open head. A close is final, so the SDK still
  activates that declaration, and a connector upgraded between the two steps goes on.
- Refused execution reports. In 01.13.02 a commit that refused the execution report of a
  known permit appended nothing, so the refusal could only be inferred from a missing
  `EXECUTION_RECORDED`. A commit now appends a ninth event type, `EXECUTION_REPORT_REFUSED`,
  when it refuses a report of a permit that is not consumed and is invalidated, or that it
  invalidates for its grant, its expiry, its state anchor or its resource windows. The event
  names the executor role as its actor, the event key in force signs it like every other
  event, its subject is the permit's `intent_id`, and its payload
  carries `permit_hash`, `execution_request_hash`, `outcome`, `downstream_receipt_hash` and
  `refusal_code`. It is appended for the first such report of each outcome of a permit that
  names the permit's own connector and binding and whose permit body still hashes to its
  permit hash, so a permit has at most three. A report that arrives after the end of the
  declaration is recorded too, under the reason the permit carries, which is
  `PERMIT_EXPIRED` unless it was invalidated earlier, since no permit outlives its
  declaration, and its caller reads `DECLARATION_OUTSIDE_VALIDITY`. A repeat or a later report
  of the same outcome, a refusal that leaves the permit live, an unknown permit, a malformed
  request and a replay of a recorded execution append nothing. The caller receives the same
  exception, code and HTTP status as before, except in working mode when the witness cannot
  confirm the changed state. The caller then receives the witness failure, for example
  `WITNESS_UNAVAILABLE` with 503, and a record already stored as pending is promoted by the
  next call that reaches the witness. The event is appended before the refusal is raised and
  outside the
  transaction a commit restores, so the SQLite store and working mode keep it with the
  invalidation; an event that cannot be appended travels only as the refusal's cause, and the
  permit's next refused report of that outcome tries again. An interruption that
  is no `Exception`, such as `KeyboardInterrupt` while the event is signed, undoes the whole
  call in a state store, the invalidation included. A commit now reads each field of the
  request once and requires its outcome to be a native `str`, so an object of a `str`
  subclass is refused with `EXECUTION_OUTCOME` before the permit is read. It also requires
  each field name of the request to be a native `str` and refuses any other with
  `EXECUTION_FIELDS`. This record adds no field to the state, since the chain is the one
  record of the fact, and restore holds each such event to the form the commit writes and to
  the permit it names, which must be held, unconsumed, invalidated for the event's code, of
  the event's intent and named by no other such event with the same outcome. Neither export
  format nor the observer surface projects the event. An OTCS finalization the Ledger refuses
  after OTCS took the append, and a definitive OTCS rejection that returns after the permit
  stopped being live, are recorded this way, the first with the OTCS receipt digest.
- Stored state 2.2.0. The state records how the two resolver places are wired, whether a
  resolver is wired and the `configuration_id` it declares, and a process whose own record
  differs is refused with `STATE_RESOLVER_CONFIGURATION_MISMATCH`. Two resolvers that declare
  no `configuration_id` look alike to the record. A process constructed with
  `adopt_resolver_configuration=True` accepts the record it first finds until the state holds
  its own, which its first stored call writes or which it finds there, and refuses every other
  record from then on.
  The loader still reads the 2.1.0 format, in which 01.13.02 wrote, and the
  2.0.0 format. Both lack the record, and the next write adds it. A 2.2.0 state does not load
  in an SDK before this release, which accepts only 2.1.0 and 2.0.0.
- OTCS outbox rows carry a MAC under a key the engine derives for the outbox. `OTCSBridge`
  passes that key to `SQLiteOTCSOutbox`, whose keyword `row_key` of at least 32 bytes is
  required, and `OTCSBridge.outbox_record` reads a row without it. An outbox that
  holds rows an earlier version wrote is refused with `OTCS_OUTBOX_ROW_MAC` when it is opened
  and stays as it was, so that version can still bring its rows to an end. It needs the
  engine's state for that and cannot load a 2.2.0 state, so bring the rows to their end before
  any process of this release writes that state, reconcile them and start a new outbox. An
  earlier outbox without rows gains the columns it lacks.
  The 01.13.02 recovery of a `CALLING` row that an earlier version wrote no
  longer holds. A rollback of a row to an earlier authentic copy is not caught.
- Task-handoff example. `handoff(..., operation=key)` names a handoff with the caller's
  key, and `operation(key)` reads the Ledger's decision, the permit, the local delivery
  state, the recorded outcome and the receipt after a lost reply. With a key the intent is
  `intent:<key>` and the idempotency key is `idem:<key>`, and without one they are as
  before. `TaskHandoff(..., intake=True)` makes the commit of a stored delivery wait for the
  receiver's intake receipt (`take_in`) and records it as the downstream receipt.
  `take_in(slot)` keeps each envelope it confirms with the rows the reader holds, so the
  receiver still holds the envelope its intake receipt names after the transport loses its
  rows. `accept_report(slot)` names the rows the transport shows incomplete, which
  `accept()` now leaves out instead of failing on them; such a row stays in the
  transport's queue only until an acknowledgment of its attempt removes all rows of that
  attempt. A row's key compares in upper case. The scan of a task's staged permits reads
  them in one call of `architect_executions`.
- Task-handoff example. `assignment(task_id, slot)` gives the digest of the capsule a slot
  holds by its current delegation, the top of the task's stack, or `None`. It raises
  `TASK_UNRECONCILED` while a transition the Ledger records for the task is not settled
  here. After an escalation and a new delegation to the same slot, a receiver compares
  each accepted digest with it.
- Task-handoff example. A resend in `resume()` that meets `TRANSPORT_ATTEMPT_CONFLICT` is
  reported as `PENDING` with that reason. Before, the delivery stayed uncertain with no
  result in that call.
- Task-handoff example. An integrity failure the Ledger raises at a commit, or at the
  authority check before a send, is the outcome `INTEGRITY_FAILURE` with the Ledger's code.
  The example reads no permit after it, sends nothing more and keeps the delivery's state. At a
  commit the envelope may already be with the transport. An answer of the authority check that
  is not one about the permit, or that neither verifies it nor names a reason, is answered the
  same way. Before, it raised `RETRY_PERMIT_UNVERIFIED` out of `handoff()` and `resume()`, and an
  integrity failure left the delivery `PENDING`, as one that waits for another try.
- Task-handoff example. A delivery that was never sent and whose permit the Ledger's check
  reads as expired is given up, and its commit lets the Ledger settle the permit at its own
  clock and under its own lock. While the windows are still open and the declaration still
  accepts commits it settles as `REFUSED` with `PERMIT_EXPIRED`, and its capsule revision is
  freed. A refusal of that commit settles the delivery only when the permit's recorded
  invalidation reason matches the refusal code, and the delivery stays `PENDING` otherwise.
  Before, it stayed `PENDING` with `PERMIT_EXPIRED` until another Ledger operation
  invalidated the permit or a window closed. A `handoff()` whose ALLOW arrives after the
  permit's lifetime now asks for that commit itself and so returns `REFUSED` in that case,
  where it returned `PENDING`, unless it holds before the commit. A delivery that was marked
  as sent waits for its window as before.
- Task-handoff example. A document without a JSON form, or with a number that is not finite, is
  refused with `DOCUMENT_ENCODING` before a step is taken. Some of them left `handoff()` as a
  raw error, and one with a NaN took a step that the Ledger then refused.
- Local release example. The target names a malformed deadline with `TARGET_EXPIRY` and a
  malformed clock with `TARGET_CLOCK`, and it records the reading of its clock that it compared
  with the deadline. An outbox row that another hand changed is refused with
  `OUTBOX_AUTHENTICATION` whatever it holds, and a recovery under a key that no row can have
  with `OUTBOX_MISSING`. Before, some of these ended in a raw error, and the target's process
  then sent no answer. The client waits up to 30 seconds for an answer, as long as the target
  may wait for its database, where it waited three, and the target up to ten seconds for a
  body, where it waited two.
- Spectrum observation example. A launch that failed is read by the contracts of one that
  passed. Each connection that was complete keeps its result, Delta E included, which was left
  out, and a connection reads as `VERIFIED` only when its report is JSON and names the digests
  measured before the run, where the lines around the report were enough. A launch that passed
  and printed more for NCNC than its checks and one line of JSON is refused with
  `CONNECTION_RESULT`, where the further lines were passed over. An output path whose folder
  is absent is refused with `OUTPUT_PARENT` before the launch, and a measured file that the
  checkout lacks with `SOURCE_MODULE`.
- Add a second reader of the event chain in Rust, `rust/nc25ol-verify`, with the standard
  library only. For a chain signed under HMAC-SHA256 keys it answers what
  `AppendOnlyLedger.verify` answers, and it is held to vectors
  the Python reference writes (25 canonical JSON cases, 13 chain variants with one key
  rotation). `vectors/export_vectors.py --check` writes neither vector file and reports a
  stale one by comparing bytes, so a copy with CRLF line ends is stale too, and the
  exporter refuses a vector whose name states a depth that its value does not have. The
  crate README and the script's own text run it with `python -B`, as CI does, since
  without `-B` Python writes bytecode for the SDK the script imports. The reader refuses a
  history with an Ed25519 key and reads neither receipts nor the SQLite store. The crate ships its
  `Cargo.lock`, the licence names its Markdown under CC BY 4.0 and its code under MIT, its
  README asks for a target directory outside the package, and CI tests it with a pinned
  toolchain and `--locked`.
- Add `CONTRIBUTORS.md`. It names, in two lists, the people whose questions, reviews,
  advice or independent work changed what the package does or claims, and the
  contributors of code. An entry is neither authorship of the implementation nor an
  endorsement of the package.
- `LICENSE` has a third section for the noncommercial terms of `profiles/weights-propose`, and
  each shipped file except `LICENSE` stands in exactly one of its four lists. `CITATION.cff`
  refers to `LICENSE`, where it named MIT and CC BY 4.0, because in that format a list of
  licences offers a choice between them for the whole package. The package check of the
  lists covers the whole manifest and no longer the root documents alone, which it still holds
  to the documentation list.
- Two statements are corrected. The specification says that a grant revocation before commit
  invalidates every outstanding permit issued under that grant, where it said every
  outstanding permit. The README names the result in `examples/spectrum_release/RESULT.md` as
  the all-layer run of Spectrum `v00.13.02`, where it named an earlier XIV/XV-only release.
- Texts. The README files, the runbook, the authoring checklist, the state-witness guide,
  READING, SECURITY, ADOPTERS, the examples, the field census, the acceptance report, two
  schema descriptions and the specification are written in full sentences where they used
  a label followed by a colon. Data lines keep their colons, and so do files that another
  file pins by hash. The banking questionnaire crosswalk keeps the bytes that the profile's
  mapping witness pins.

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
  commit differs on two points. A commit for a consumed permit is answered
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
  dimensions, resource names, flag names - are no longer read as field names,
  so a scope value keeps its case even under a dimension spelled like a declared
  hash field, so two requests that differ only there conflict under one
  idempotency key instead of replaying each other. The inventory of these maps
  is compared against the schemas like the hash fields. The state now carries
  version `2.1.0` and lists the idempotency keys recorded under the earlier
  rule. A `2.0.0` state, written under that rule, still loads, and all its keys
  are listed. On a listed key, a request with a SHA-256 under a hash-named key
  below such a map meets `IDEMPOTENCY_CONFLICT`, never the stored decision, because the
  earlier rule folded that value's case, so its record cannot tell such requests
  apart. Any other request on a listed key, and every request on a key recorded
  since, compares as before, and an exact retry is not refused as a conflict and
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
  reports the permit invalidated. The resend check itself invalidates nothing.
  Until another Ledger operation invalidates the permit, a window closes or the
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
  deliveries. A delegation holds its revision while unsettled and once a send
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
  the task takes no other transition, and a new handoff is refused with
  `TASK_UNRECONCILED`, or raises the error of the Ledger read of recorded
  executions when that read fails, and other commits of the task wait. `resume()` first applies recorded transitions, then
  commits staged deliveries that need no transport. Before resending an
  uncertain or interrupted delivery, it checks the task head and permit.
  If a recorded execution still awaits read-back, both resend and commit
  for that task wait. Other tasks can continue.
  The first send of a handoff makes the same checks as a resend, so an `ALLOW`
  that arrives after a window closed or the permit expired sends nothing, and
  `handoff()` then reports `transport` as `None`. Neither sends a delivery whose
  capsule or task window is found closed. The window is checked before the
  authority check and again immediately before the send, and the Ledger is
  asked to record a failed delivery once the delivery is committed, at once
  unless the handoff holds before commit; a window that closes after that last check can still let the
  envelope reach the transport.
  If the window closes during the send itself, the envelope may still reach
  the transport; the commit asks the Ledger to record a failed delivery if
  the window is closed when it builds its request. Immediately before the send the
  permit's time bounds are checked too, by the SDK's rule for them, so a permit that expired during the authority check while the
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
  delivery being made or left uncertain is sent, and `deliver()` refuses any other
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
  records no invalidation, so the delivery stays `PENDING`, and a delegation
  keeps its capsule revision. While
  another recorded execution of the task waits, the example returns
  `PENDING` after reading recorded executions and without submitting a commit.
  The evaluation lookups are made per task. A lookup refused with
  `DECISION_UNKNOWN` releases the task, and any other `Exception` there leaves
  that evaluation pending, not a delivery already queued. Every other
  transport and Ledger call, the read of recorded executions included, is made
  per permit, and one that raises an `Exception` leaves its own permit unsettled,
  and while that permit's recorded execution stays unsettled the other
  commits of its task wait too. A commit, and the authority check before a
  resend, also read the recorded executions of the task's other permits in
  the stored or undelivered state. While that read fails, the permit waits
  too, even if no other
  transition is recorded. The first such error reaches the caller after
  the other permits were tried, without that call's results; an error of the
  permit read after a commit refusal leaves that commit `PENDING` instead. `commit()`
  then answers a permit whose execution was settled locally with
  `REPLAY_REFUSED` and its recorded `COMMITTED` or `FAILED` outcome. A
  permit already marked as definitively refused returns `REFUSED` again. A refusal the Ledger returns to a commit is an outcome,
  `PENDING` or `REFUSED`, not an error, and a delivery still uncertain after
  its retry is not in the result of `resume()`, since it stays pending. The SDK's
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
  current assignment. After an escalation and a new delegation to the same
  slot, one read can accept both, and the current one is the top of the task's
  stack. A matching
  unconfirmed row stays held until the Ledger records an execution for the
  permit or this orchestrator marks the permit refused. If it is still
  unconfirmed then, the reader rejects it.
- The task-handoff example trusts its transport, since no receipt comes from the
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
  `NOT_STAGED`, since the example records no execution for it and leaves the permit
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
  first verdict line after it in the same stream, which must be a bare `OK`. An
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
  and the example commands run with colour off (`PYTHON_COLORS=0`), because from Python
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
  path, because on Windows and macOS that directory can be reached through a short or
  linked name that differs from the resolved path the acceptance runner writes.
  The test of the target's start waits ten seconds for its port line, as the
  scenario does, and a start that hangs fails by name instead of holding the run.
- When a request's claims fail the checks of more than one resource, the effect
  gate takes the resources in ascending `resource_id` order, as the commit-time
  window check already did, so the architect's reason is the same in every run;
  the specification (6.3), the README and the runbook state this order.
  Before, it took them in the iteration order of a set, which follows Python's
  string hashing, so with the amount over its per-intent limit and the count over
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
recorded, because its 26,737,728-byte cover image is above the 16 MiB limit for every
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
  (the works carry no stitch, since the launcher pins and checks them and no child runs them),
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
  8 MiB, because the thirteen-layer composition's committed sources fit once whole trees
  ship without media, preprints and packed companion copies, and the owner chose to ship the
  whole trees. A local development run committed a 2,092,431-byte archive within the
  8,388,608-byte ceiling, with 26 recorded exclusions.
- Windows portability, fixed as a class. `with sqlite3.connect(...)` used directly as a
  context manager never closes the connection (the sqlite3 context manager only commits or
  rolls back), and an open connection kept `lineage.sqlite` undeletable on native Windows
  (`PermissionError: [WinError 32]` in `semantic_contracts`). All seven occurrences now use
  `contextlib.closing` with an explicit `commit()` where the old block relied on
  commit-on-exit. A stdlib-only static guard in the core suite scans every tracked Python
  file and fails, naming file and line, on the banned form; a mutation runner plants it in
  a copy and proves the guard reddens first. Behaviour is unchanged, with the same commits,
  isolation levels and error paths.
- Both examples keep their existing guards, namely clean quiescent checkouts with exact pins, no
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
independent review of 01.09.03. It closes the defects the review reproduced
and states the limits it found.

When upgrading from 01.09.03, every declaration must carry `revision`
(`revision_index`, `predecessor_declaration_hash`, `revision_budget`); a
declaration without it is refused with `DECLARATION_FIELDS`. Give an existing declaration
`{"revision_index": 0, "predecessor_declaration_hash": null, "revision_budget": <the number of revisions its connector may ever have>}`.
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
  connector. The genesis opens it and fixes `revision_budget`, a second
  genesis is refused, `close_for_revision` closes the head for one named
  successor and records `DECLARATION_SUPERSEDED` with the capacity it carries
  (remaining capacity less active reservations), and the successor activates
  only as the next index after a closed head that names it, under the same
  budget and within it, with at most the carried capacity. A superseded
  declaration (new registry and engine state `SUPERSEDED`) admits no new grant
  or evaluation; permits issued before may still commit. Without the registry
  only a genesis activates, and a re-versioned declaration that presents
  itself as a new genesis still starts with its full capacity, because the counter
  binds only the declarations admitted through one shared registry, which the
  deployment must use for every engine of the connector. Before this, a new declaration version restored
  the full capacity at no revision cost, which the core's two-budget closure
  forbids; crosswalk `A53-A59-REVISION` and section 14 now describe the
  mechanism. The new refusals are `DECLARATION_REVISION`, `REVISION_INDEX`,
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
- Moves the observer export to format `nc25ol-observer-export/v2`, in which each grant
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
- In the OTCS bridge, a definitive rejection of a retry from `CALLING` or `AMBIGUOUS`
  can no longer be recorded as a failed execution or as `NOT_EXECUTED`, because the
  earlier call may have committed, so the row goes to
  `RECONCILIATION_REQUIRED` with `OTCS_REJECTED_AFTER_PRIOR_CALL`. The port
  contract requires a known project-scoped key to be answered with its
  original receipt before any head comparison. OTCS digests travel on the wire
  and stay in the stored receipt exactly as OTCS supplied them; comparisons
  ignore case.
- In the OTCS bridge, a downstream call holds its outbox row under a lease (new
  columns `lease_owner` and `lease_until`; constructor argument
  `call_lease_seconds`, default 120, at most 900). `recover` refuses a row
  whose lease is live with `OTCS_CALL_IN_FLIGHT` and takes over only an
  expired one; a worker whose lease was taken over writes nothing and raises
  `OTCS_LEASE_LOST`. Before this, a recovery run during an in-flight call made
  a second downstream call, and with a port without idempotent replay a second
  effect. The lease must exceed the port's call timeout. The new refusals are
  `OTCS_CALL_IN_FLIGHT`, `OTCS_CALL_LEASE_SECONDS`, `OTCS_LEASE_LOST`.
  On upgrade, the constructor adds the two columns to an outbox of 01.09.03,
  and an outbox so migrated is refused by 01.09.03; a `CALLING` row written by
  01.09.03 has no lease and counts as expired, so drain 01.09.03 workers before
  01.09.04 workers run recovery.
- States, in the README, the specification, the runbook, the authoring
  checklist and the core crosswalk, that across time the disposition tells a structural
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

When upgrading from 01.09.02, a declaration written for 01.09.02 that still carries
any of the 17 removed fields listed in `DECLARATION-FIELDS.md` is refused under
01.09.03. The packaged declaration schema no longer admits them, and
`validate_declaration` names the unknown field under the code of its section,
`DECLARATION_FIELDS` for `predecessor_declaration_hash` and `evidence_refs`,
and `CONNECTOR`, `STRUCTURAL_BUDGET`, `GOVERNANCE` or `INTERFACES` for the
others. Remove those fields before upgrading. The declaration hash, the SHA-256
of the whole declaration, then changes, so grants and intents must carry the new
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
- Adds a separately verifiable observer export, in which the operator signs the chain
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
  form the engine writes it in, a grant to the grant contract, less the expiry
  check that belongs to the moment of issue; a decision, a permit body, an
  idempotency result and a replay receipt to their fields, the permit body and
  the receipt under their own hashes; and an event the chain has verified to
  its fields and to the payload fields the observer projection reads. A grant
  whose permitted actions are stored as one string is refused, where it was
  read as text and every action whose identifier occurs in it passed the
  grant's action check. A value nested deeper than any record admits, and
  stored text the parser cannot read, are refused as well.
- Stops the secret-name guard from refusing identifiers the profile declares, so a
  declared flag, resource or action named like a secret is evaluated, while
  undeclared keys, free-form mappings and all values keep the guard.
- Refuses a C1 control character in a request path with the same opaque 404 as
  C0 and DEL, reading the path as UTF-8 when the whole of it decodes and one
  character per byte when it does not. U+2028 and U+2029 are not control
  characters, and a selector carrying them in UTF-8 is answered 400 as malformed,
  as in 01.09.02, and the error message now shows each as one character, not
  as its three bytes.
- States in the OpenAPI contract the identifier pattern of the registry
  `connector_id`, the 404 for a path that carries a control character, and that
  ambiguity flags are among the connector claims a production adapter must not
  trust. The specification, runbook and profile authoring checklist name
  ambiguity flags the same way.
- Corrects the OpenAPI contract, the specification and the runbook on what
  resolver output binds, which is the permit's own request hash. The request hash on the
  operator result and the architect decision covers the submitted intent and
  evidence bundle, not the resolved results.
- Corrects the specification where 01.09.02 said more or less than the code
  does. Only a profile-seal, declaration-seal or event-chain failure blocks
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
  through such a rebinding, and the README now says the version rule binds approved
  production artefacts, not these synthetic fixtures.
- Brings the README files, runbook, security and reading guides and the SDK
  docstrings in line with the code, namely the local-release example's nine-step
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
- Corrects the 0.0.8 entry on the conformance suite. Its status check compares
  a curated table of route statuses with what each route declares, and the
  table is not derived from the statuses the adapter is observed to emit.
- Grounds the acceptance figures in checks that can fail. A unittest step's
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
  the interpreter, since a list nested 50 000 deep raised `RecursionError` on Python
  3.12 and parsed on Python 3.14, so the same bytes were refused under two
  different codes. They are now `EVIDENCE_JSON_INVALID` on every interpreter.
- A virtual environment made as `.venv` or `venv` in the package root is left
  out of the package manifest and of every package check, and git ignores both.
  Taken in, its files failed `no_build_artefacts` and
  `package_manifest_coverage`, and the `.docx` templates it carries stopped the
  acceptance run on `BOUND_DOCUMENT_COUNT:3`. README says where to make the
  environment.
- The runbook's optional pytest collection names its precondition, which is that pytest is
  not in `requirements-lock.txt` and is installed separately.
- Python 3.14 is supported. The full acceptance passes on 3.14.4, the hashes in
  `requirements-lock.txt` cover its wheels, and CI runs 3.11, 3.12 and 3.14.
- The recorded source release (`examples/spectrum_release/RESULT.md` and its
  `result.json`) uses Tectonica Spectrum `v00.09.02`. Its archive packages the
  Spectrum root, whose README and CHANGELOG changed in `v00.09.02`, so the
  example was run again on that release; the new result replaces the record
  made on `v00.09.01`.
- The package verifier checks the pair with Spectrum, namely the pairing line of the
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
  Tectonica Spectrum `v00.09.01`, its root and its XIV and XV layers.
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
  deployment used hex-shaped values, so an idempotency key differing only in
  case produced one identity with two stored entries, so a single logical
  request could hold two reservations and be executed twice, and two
  different principals presenting one key replayed each other's permit past
  the authority check. The inventory is compared against the schemas by a
  regression case.
- A value of the wrong type stays inside the refusal vocabulary. A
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
- Repeats are idempotent by state. Revoking a revoked grant records no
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
- `RESOURCE_LIMIT_MISSING` left the architect decision vocabulary, because the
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
  procedure over the exact bytes the baseline binds, with two closed-world
  vocabularies kept apart (engine refusal codes and adapter wire codes), two
  emission-point quantities reported side by side (every site a refusal can
  leave from, and the subset whose code is a single static literal) with the
  dynamic gap enumerated site by site, refusal codes raised during an
  in-process run of the acceptance suites attributed by the constructing
  frame, and proof observed at runtime rather than parsed from test idioms, so a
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
  ratchet, and regenerating it refuses to lose a witness, drop a code from the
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
- Widened several checks from one member to their whole domain. The public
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
- Witnessed six more refusal codes, namely the evidence bundle's shape guards, the
  scope binding's coverage and range order, and both execution-time bounds
  of a permit.

## 0.0.6

- Halted the two permit-key custody operations on a local integrity failure,
  the last public operations that ran on an engine whose event chain no
  longer verified, and added a public-surface sweep for the halt mirroring
  the scope sweep.
- Released reserved structural capacity when a permit signing key is revoked,
  since a permit signed under a revoked key can never commit, so both revocation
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

- Initial release with a domain-neutral connection contract, standard-library
  reference engine and WSGI adapter, role-separated wire contract, JSON
  Schemas, two reference profiles with executable fixtures, and the acceptance
  and conformance suites.
