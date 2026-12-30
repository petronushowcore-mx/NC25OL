# Lineage

Lineage stores task branches, attempts and result acceptance in SQLite.

## Repository layout

- [Task journal](lineage.py)
- [Ledger profile](ledger_profile/)
- [Runner readiness adapter](runner_readiness.py)
- [Dependency pins](dependency-pins.json)
- [Working profile Python pins](requirements-profile.txt)
- [Reproduction inputs and environment](REPRODUCE.json)

For NC25OL integration, place this directory under `profiles/lineage/` as a new directory. Keep this README and its attributes with the package.

## Local reproduction

Run the commands from this package directory. Choose a fresh report path on each run.

```bash
python3 -B check_package.py --imports
python3 -B test_lineage.py
python3 -B test_runner_readiness.py
lineage_run=$(mktemp -d)
python3 -B reproduce.py --input reproduce-input.json --out "$lineage_run/result.json"
```

```powershell
py -3 -B check_package.py --imports
py -3 -B test_lineage.py
py -3 -B test_runner_readiness.py
$lineageRun = Join-Path ([System.IO.Path]::GetTempPath()) ("lineage-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $lineageRun | Out-Null
py -3 -B reproduce.py --input reproduce-input.json --out (Join-Path $lineageRun "result.json")
```

`test_lineage.py` holds each check of the journal to a case that the check refuses, and `test_runner_readiness.py` does the same for the runner adapter. The standalone result records task isolation and readiness switching as separate checks. Without `--out` the report goes to a new temporary directory, and the command prints its path.

## Replacing an executor before it starts

The issuer of a step can withdraw its selection until the journal records permission to start. Pass the exact attempt ID returned by `select_activation`. Use the same ID when selecting the replacement.

```python
app.withdraw_activation(silent_attempt, issuer)
replacement = app.select_activation(step, issuer, actor=other_executor, after_attempt=silent_attempt)
app.deliver_activation(replacement, profile.prover)
app.confirm_readiness(replacement, resolve_readiness)
app.enable_activation(replacement)
```

For a model, pass both `model` and `model_version` at selection. The trusted resolver must verify readiness for the new binding. Delivery alone gives no permission to execute.

Withdrawal and enablement are serialized. If enablement wins, withdrawal fails with `ACTIVATION_ALREADY_ENABLED`, and once the step has an accepted result it fails with `STEP_CLOSED`. Otherwise the journal records one `activation_withdrawn` event. An existing readiness receipt remains in the history. A late reply cannot enable the old selection. Repeating the withdrawal returns the same ID and leaves any replacement alone. After a restart, `app.activation(silent_attempt)["withdrawn"]` reports the decision.

If the parent changes after readiness but before enablement, withdraw the stale selection and choose under the current parent. After withdrawing an alternative, the issuer can select the previous worker again without supplying a model. Each selection needs its own delivery and readiness receipt.

The step keeps waiting between withdrawal and replacement. The replacement names the withdrawn attempt in `replaces_withdrawn`, checks its parent again and keeps the last running attempt in `previous_attempt`. If that attempt exists, its successor can start only after a recorded criterion rejection, or after the issuer has given the attempt up as the next section says. The earlier executor can still return a result until the switch takes effect.

## Giving up an attempt

An enabled executor may never answer, and the delivery of a plain assignment may never be confirmed. The journal keeps no clock. The issuer of the step decides how long it waits, and then it says that it waits no longer.

```python
app.abandon_attempt(silent_attempt, issuer)
replacement = app.select_activation(step, issuer, actor=other_executor, after_attempt=silent_attempt)
```

The successor of a plain attempt can also be a retry, `app.retry(step, issuer, profile.prover, after_attempt=silent_attempt, actor=other_executor)`. Either of them may name the same executor with the same model, since an executor that was started again may have come back.

The journal records one `attempt_abandoned` event, and repeating the call changes nothing. Only the issuer can give an attempt up, and only the one that may work now. A choice that is not enabled yet is refused with `ACTIVATION_NOT_ENABLED` and is taken back with `withdraw_activation`. After a restart, `app.branch(step)["active_attempt"]` says that the attempt is `abandoned`.

Giving up stops nobody. The executor may go on, and what it has done outside stands. Its late result still counts until the successor starts, which a retry does at once and a choice with its enablement. After that it is refused with `ATTEMPT_SUPERSEDED`. The journal asks once more directly before it hands an assignment to its prover. One that was given up by then is not sent, and its caller gets `TRANSPORT_AUTHORITY_STALE`. One that is given up after that goes on, so a prover asks `app.transport_authority(binding, "TASK_DELEGATE")` itself before it sends, as the address of the Ledger profile does.

A result that came back is judged before a successor starts, since the work may be done already. Until `accept` has rejected it, the successor is refused with `RETRY_REJECTION_REQUIRED` or `PREVIOUS_OUTCOME_UNRESOLVED`. When the criterion raises an error or gives no verdict, `accept` says so and leaves a `criterion_failed` event, and then the word of the issuer is enough. A journal that was opened without this criterion answers `CRITERION_UNAVAILABLE`, which judges nothing and frees nobody, so open it with the criterion. A result that has passed keeps its verdict while it waits for the children of its step, and no successor starts.

The Ledger can have a return that this journal has not seen. So the start of a successor asks the reader of returns too, and while there is one, it is refused with `RETURN_UNREAD`. Take that result with `recover_return`, and when the journal never learned of the delivery, read it with `dispatch` first. A reader that fails refuses the start with `RETURN_UNCONFIRMED`, and a journal without a reader refuses it with `RETURN_READER_REQUIRED`. The reader is not asked about a delivery that is confirmed and did not go through the Ledger.

Every process that gives attempts up, withdraws choices or starts successors installs its own reader with `app.bind_return_reader(profile.resolve_return, profile.envelopes_held)`. The second argument keeps the connectors of that work folder from storing an envelope while one of these calls is checked and recorded. So a return is there when the reader is asked, or it comes too late and is not stored. Without that argument one can still slip in between. A prover of your own is as exact when it asks `app.transport_authority` and sends under a lock that this argument takes as well. A process that sends nothing through the Ledger says so with a reader that answers `None`.

A return whose connector stopped before it was reported is reported by that question, while its permit lives. After that the Ledger records it no more, though its bytes are at their address. The start and `recover_return` are then refused with `RETURN_UNCONFIRMED`, and `__cause__` says `RETURN_UNRECORDED`, until the issuer has the bytes and says so.

```python
binding = app.attempt_binding(silent_attempt)
body = profile.take_unrecorded_return(binding, issuer)
result_file.write_bytes(body)  # a store of the issuer that outlives its process
profile.take_unrecorded_return(binding, issuer, kept=result_file.read_bytes())
```

The first call sets no mark, so an issuer that stopped before it had stored the bytes asks again, and no successor starts before the second. The bytes can be read later as well. The next executor can return the same bytes, so that nobody does the work twice.

Read the evidence of an unconfirmed delivery with `dispatch` before you give it up. The Ledger learns a grant when it is delivered, so it may never have seen that of an unconfirmed attempt. A retry that goes to another executor after such an attempt therefore names the attempt in `replaces_unconfirmed`, and a choice names it only in `previous_attempt`. In both, `previous_grant_id` stays with the last grant that was confirmed.

## Limits

- Lineage trusts its SQLite file. It holds the rows to one another and does not establish who wrote them, so keep the file where only its owner can write.
- An attempt is handed to its prover once. If that call fails, the caller gets `DISPATCH_OUTCOME_UNKNOWN` with the reason in `__cause__`. Further delivery calls on an open attempt read evidence through `reconcile`. Once a choice follows a plain attempt, `dispatch` and the `retry` that made the attempt still read its evidence, and a new `retry` is refused with `ACTIVATION_SELECTION_REQUIRED`. A plain dispatch with no evidence of delivery stays waiting until its issuer gives it up. An activation awaiting readiness can be withdrawn even if its delivery is unconfirmed.
- A prover answers with two records, that of the transport and that of the Ledger. Each names itself in `id` by a text that is not blank, and the list of the two has a JSON form that reads back unchanged and stands at most 64 levels deep. The same depth holds for a readiness and for a return, and one that 01.13.03 stored deeper is still read. Another answer is refused with `TRANSPORT_UNVERIFIED`, `LEDGER_TRANSITION_UNVERIFIED` or `DISPATCH_PROOF_FORMAT`, and nothing of it is stored. The journal checks and stores its own copy, so what a courier or a runner changes in its record afterwards changes nothing here.
- Withdrawing and giving up are explicit. Neither can stop an enabled executor, cancel a transport already in flight, refund a committed assignment or transfer authority over required children. If a delivery commits after withdrawal, Lineage leaves it out of the journal. Read its evidence in Ledger with `profile.reconcile(app.activation(silent_attempt)["binding"])`.
- A process that still runs 01.13.03 on the same store does not read that an attempt was given up. It refuses the successor with `RETRY_REJECTION_REQUIRED` or `PREVIOUS_OUTCOME_UNRESOLVED`, and its courier may still send the assignment, so end it before you give an attempt up.
- A criterion runs while the store is held, and so does the reader of returns at the start of a successor. Another process that writes waits up to thirty seconds and is then refused with `STORE_UNAVAILABLE`, so a slow check belongs outside the criterion. Neither of them can change the journal that asks it. Such a call is refused at once, with `STORE_UNAVAILABLE` as well. The call around it goes on when the criterion or the reader takes that refusal. One that lets it out has failed, as with any other error.
- `STORE_UNAVAILABLE` also answers every call on a store that cannot be used, for example a file that is no Lineage store, a damaged file or a failing disk. A call that gives up, withdraws or starts gets it as well when the connector's envelopes cannot be held, with the reason in `__cause__`. When the connector fails to let them go afterwards, the answer is `ENVELOPES_STILL_HELD`. The change is recorded by then, and this call has sent nothing, though an earlier one may have. So make the same call again once the connector works. A retry then reads the evidence of its attempt. `DISPATCH_OUTCOME_UNKNOWN` says that its caller has no confirmation, also when the evidence could not be read, so it does not say that nothing was delivered. Whether to give that attempt up is the issuer's decision. When the store cannot be written after a delivery, the answer is `DISPATCH_OUTCOME_UNKNOWN`, and a later call reads the evidence. A damaged row is refused under the name of the check that reads it.
- A reader of returns that fails has confirmed nothing. The caller gets `RETURN_UNCONFIRMED` with the reason in `__cause__`.
- The Ledger profile's declaration has the budget of 50 assignments with their returns (see the [limits of the profile](ledger_profile/README.md#limits)).

## Ledger profile with public SDKs

Prepare the SDK checkouts once. Use the same verified directories for offline runs.
Install the working profile's pinned Python packages in the environment used for the SDK examples. For an offline installation, provide a prepared wheel directory to `pip install --no-index --find-links`.

```bash
lineage_deps=$(mktemp -d)
git -c core.autocrlf=false clone --no-checkout https://github.com/petronushowcore-mx/NC25OL.git "$lineage_deps/nc25ol"
git -C "$lineage_deps/nc25ol" -c core.autocrlf=false checkout --detach refs/tags/v01.13.04
git -c core.autocrlf=false clone --no-checkout https://github.com/petronushowcore-mx/notification-courier.git "$lineage_deps/coura"
git -C "$lineage_deps/coura" -c core.autocrlf=false checkout --detach f14fa8b028b31ddfddca7707d6370143c84799b6
python3 -B check_package.py --deps "$lineage_deps"
python3 -m pip install -r requirements-profile.txt
python3 -B ledger_profile/test_profile.py --deps "$lineage_deps" --work "$lineage_run"
python3 -B ledger_profile/test_switch_profile.py --deps "$lineage_deps" --work "$lineage_run"
python3 -B ledger_profile/test_profile_checks.py --deps "$lineage_deps" --work "$lineage_run"
```

[Ledger SDK release](https://github.com/petronushowcore-mx/NC25OL/releases/tag/v01.13.04) · [Coura SDK commit](https://github.com/petronushowcore-mx/notification-courier/commit/f14fa8b028b31ddfddca7707d6370143c84799b6)

Inside the Ledger package the profile takes the SDK from the package and checks each module against `PACKAGE-MANIFEST.json` before importing it, so there the profile tests need only the Coura checkout in `--deps`. `check_package.py --deps` checks all four pinned files, the three SDK modules and `courier.py`, so it takes the full directory prepared above. Inside the package, run `check_package.py --imports` without `--deps`. `check_package.py` also requires the two pin files to agree and, inside the package, to match the package manifest.
