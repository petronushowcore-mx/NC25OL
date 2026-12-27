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

The step keeps waiting between withdrawal and replacement. The replacement names the withdrawn attempt in `replaces_withdrawn`, checks its parent again and keeps the last running attempt in `previous_attempt`. If that attempt exists, it must have a recorded criterion rejection before its successor can start. The earlier executor can still return a result until the switch takes effect.

## Limits

- Lineage trusts its SQLite file. It holds the rows to one another and does not establish who wrote them, so keep the file where only its owner can write.
- An attempt is handed to its prover once. If that call fails, the caller gets `DISPATCH_OUTCOME_UNKNOWN` with the reason in `__cause__`. Further delivery calls on an open attempt read evidence through `reconcile`. Once a choice follows a plain attempt, `dispatch` still reads the evidence of that attempt and `retry` is refused with `ACTIVATION_SELECTION_REQUIRED`. A plain dispatch with no evidence of delivery stays waiting. An activation awaiting readiness can be withdrawn even if its delivery is unconfirmed.
- A prover answers with two records, that of the transport and that of the Ledger. Each names itself in `id` by a text that is not blank, and all of both has a JSON form that reads back unchanged. Another answer is refused with `TRANSPORT_UNVERIFIED`, `LEDGER_TRANSITION_UNVERIFIED` or `DISPATCH_PROOF_FORMAT`, and nothing of it is stored. The journal checks and stores its own copy, so what a courier or a runner changes in its record afterwards changes nothing here.
- Withdrawal is explicit. It cannot stop an enabled executor, cancel a transport already in flight, refund a committed assignment or transfer authority over required children. If a delivery commits after withdrawal, Lineage leaves it out of the journal. Read its evidence in Ledger with `profile.reconcile(app.activation(silent_attempt)["binding"])`.
- A criterion runs while the store is held. Another process that writes waits up to thirty seconds and is then refused with `STORE_UNAVAILABLE`, so a slow check belongs outside the criterion.
- `STORE_UNAVAILABLE` also answers every call on a store that cannot be used, for example a file that is no Lineage store, a damaged file or a failing disk. When the store cannot be written after a delivery, the answer is `DISPATCH_OUTCOME_UNKNOWN`, and a later call reads the evidence.
- The Ledger profile's declaration has the budget of 50 assignments with their returns (see the [limits of the profile](ledger_profile/README.md#limits)).

## Ledger profile with public SDKs

Prepare the SDK checkouts once. Use the same verified directories for offline runs.
Install the working profile's pinned Python packages in the environment used for the SDK examples. For an offline installation, provide a prepared wheel directory to `pip install --no-index --find-links`.

```bash
lineage_deps=$(mktemp -d)
git -c core.autocrlf=false clone --no-checkout https://github.com/petronushowcore-mx/NC25OL.git "$lineage_deps/nc25ol"
git -C "$lineage_deps/nc25ol" -c core.autocrlf=false checkout --detach refs/tags/v01.13.03
git -c core.autocrlf=false clone --no-checkout https://github.com/petronushowcore-mx/notification-courier.git "$lineage_deps/coura"
git -C "$lineage_deps/coura" -c core.autocrlf=false checkout --detach f14fa8b028b31ddfddca7707d6370143c84799b6
python3 -B check_package.py --deps "$lineage_deps"
python3 -m pip install -r requirements-profile.txt
python3 -B ledger_profile/test_profile.py --deps "$lineage_deps" --work "$lineage_run"
python3 -B ledger_profile/test_switch_profile.py --deps "$lineage_deps" --work "$lineage_run"
python3 -B ledger_profile/test_profile_checks.py --deps "$lineage_deps" --work "$lineage_run"
```

[Ledger SDK release](https://github.com/petronushowcore-mx/NC25OL/releases/tag/v01.13.03) · [Coura SDK commit](https://github.com/petronushowcore-mx/notification-courier/commit/f14fa8b028b31ddfddca7707d6370143c84799b6)

Inside the Ledger package the profile takes the SDK from the package and checks each module against `PACKAGE-MANIFEST.json` before importing it, so there the profile tests need only the Coura checkout in `--deps`. `check_package.py --deps` checks all four pinned files, the three SDK modules and `courier.py`, so it takes the full directory prepared above. Inside the package, run `check_package.py --imports` without `--deps`. `check_package.py` also requires the two pin files to agree and, inside the package, to match the package manifest.
