# Lineage Ledger profile

The profile records delegation and return in the same Ledger journal. A named grant chain authorises every attempt. Coura delivers an assignment to the named executor and delivers a result to the issuing parent. The recipient stores the exact bytes with a separate delivery receipt. Successful transport and Ledger execution leave result evaluation to Lineage.

## Dependencies and runtime

Use the three SDK modules of the NC25OL release and the Coura file at the commit that `dependency-pins.json` names. For a separate copy of the profile, set `--deps` to a directory with `nc25ol/sdk/python/` and `coura/courier.py`. Inside the Ledger package the SDK comes from the package, and `--deps` needs only `coura/courier.py`. The loader checks their SHA-256 values before execution. Use Python 3.14.4 with SQLite to reproduce the checked environment. The Ledger working mode also uses the SDK's Ed25519 dependency, `cryptography`.

The connector owner supplies `key_loader` from trusted local configuration and provisions the Ledger witness independently. The profile defaults to working mode with the system clock. `valid_from` and `valid_until` identify the configured declaration and grant window. Keep this configuration stable on reopen. A material change requires normal Ledger revision and its own authority. `state_witness` accepts a configured SDK client or a factory receiving `(witness_sdk, ledger_sdk, connector_id, protected_path, signing_key)`. The protected registry must be provisioned by its owner, who supplies `activation_evidence` to activate a draft declaration. The separate demonstration mode is explicit.

## Public interfaces

- `LedgerProfile.prover(binding)` and `LedgerProfile.prover.reconcile(binding)` supply the transport and Ledger receipts to Lineage.
- `return_result(binding, actor, body)` submits exact result bytes. `resolve_return(binding)` independently looks up the named attempt and confirms its signed relationship to the original dispatch. `Lineage.bind_return_reader(profile.resolve_return)` installs that reader for recovery and result validation.
- `read(binding, action, actor)` projects a single scoped delivery receipt and Ledger event. The connector provides the authenticated actor. Its trusted control integration provides current attempt and closure status plus public grant snapshots and activation evidence. A caller that reads another recipient's result receives a refusal.
- `export_connection(deps, participants=..., valid_from=..., valid_until=...)` returns the profile, declaration and grant documents for standard SDK authoring checks.

The profile reads a committed transition through the public SDK alone. `architect_execution` returns the recorded request digest, receipt and event under the architect role after the chain is verified, and `submitted_request_hash` recomputes the request digest that `evaluate_intent` recorded. An issued permit with no recorded execution leaves the branch waiting, and every other refusal reaches the caller with the branch left open. Inside the Ledger package the profile takes the SDK from the package and checks each module against `PACKAGE-MANIFEST.json` before importing it. A separate copy of the profile uses the pins in `dependency-pins.json`, and Coura is pinned there by commit and file digest in both cases. The connector's Coura destination is a configured transport adapter with its own public receipt readback. A missing committed transition leaves the outcome unconfirmed, with no second transport call.

## Limits

- An assignment costs 10 of the structural budget and holds another 10 as escrow for its return, so the capacity of 1000 in `connection.json` stands for 50 assignments with their returns, retries and withdrawn assignments included. The Ledger refuses the next assignment, and its step stays waiting. A revision does not refill the budget, since a successor takes at most the capacity that is left, so declare the capacity a task tree needs before the declaration is activated.
- An assignment or a return that stopped before its permit was stored was never sent, and the same call asks the Ledger about it again. A request that the Ledger has refused keeps that answer. A request that it had already allowed is sent only while that permit lives, 300 seconds. After that every call is refused with `PERMIT_EXPIRED`, and the phase stays open. Once the permit is stored, nothing is sent a second time, so a phase whose delivery failed after that stays open too.
- The attempt index waits up to thirty seconds for its lock. An index that stays locked, that is damaged or that a failing disk does not serve is refused with `ATTEMPT_INDEX_UNAVAILABLE`. During an assignment Lineage reports it as `DISPATCH_OUTCOME_UNKNOWN`. In working mode the Ledger's protected store answers `PROTECTED_STATE_UNAVAILABLE` when it cannot be used and `PROTECTED_STATE_INTEGRITY` when its file or content is not this connector's.

## Reproduce

Run the commands below from the directory that contains `lineage.py` and `ledger_profile/`.

```sh
python -B ledger_profile/test_profile.py --deps path/to/deps --work path/to/writable
python -B ledger_profile/test_profile.py --deps path/to/deps --work path/to/writable --demonstration
python -B ledger_profile/test_execution_read.py --deps path/to/deps --work path/to/writable
python -B ledger_profile/test_execution_read.py --deps path/to/deps --work path/to/writable --demonstration
python -B ledger_profile/test_profile_checks.py --deps path/to/deps --work path/to/writable
```

The last command holds each check of the profile to a case that this check refuses, and lets two connectors share one work folder. Most of its cases run in demonstration mode.

The working fixture starts an independent signed loopback witness in temporary storage. It checks trust binding, real delivery and native execution, intervening sibling events, two distinct returns, and recovery after reopening. Supply `--reference path/to/reference-connection.json` to export the prepared assignment from this fixture for SDK schema checks. The export excludes keys and result bytes.
