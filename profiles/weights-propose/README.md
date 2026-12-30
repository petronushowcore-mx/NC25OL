# Weights propose, the Ledger decides

This profile puts a small trained model in front of the task-handoff example. The model proposes what to do with a
task and to whom. Code refuses a choice that the task's facts do not allow, and the Ledger decides whether the handoff
happens. The model is G0, the rung-2 model of the work
[Weights Propose, Code and the Ledger Decide](https://github.com/petronushowcore-mx/weights-propose-ledger-decides)
(two seeds, 61 728 parameters each, grown from the rung-1 model L0, which was trained from random initialization). Its
weights, configuration and vocabulary ship here.

Commercial use of this profile is not permitted, and the Ledger runs without it. The code is licensed under the
[PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0), and the model weights,
the data and this README are licensed under
[CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/legalcode). The licences of the Ledger's own code and
documents do not extend to this profile. [LICENSE](../../LICENSE) lists the files.

Required Notice: Copyright 2026 Maksim Barziankou (MxBv)

## What happens on one decision

1. The orchestrator (`ModelHandoff`, a subclass of the example's `TaskHandoff`) reads the task's state from its own
   registry. The holder, the delegator, the depth and the remaining horizon come from there.
2. It builds the menu of (action, recipient) pairs from the declaration's instance scope, the grant and that state.
   A return and an escalation go to the delegator when there is one, a delegation goes to every other declared slot
   while one more level is allowed, and the local work step `WORK` is always offered. This is the menu the model was
   trained on.
3. The caller supplies the rest of the facts (`part`, `goal`, `parts_left`, `last`). The goal is one of the eleven
   words the models were trained on, and `part` is `none` exactly when no parts are left. Other facts are refused with
   `TASK_FACTS`. The proposer receives the facts and the menu in an order drawn from a key, and returns one value.
4. A value that is not an index into the menu never reaches the Ledger. Zero is `NO_PROPOSAL`, an integer outside
   the menu is `PROPOSAL_OUT_OF_MENU`, and anything that is not an integer (a bool included) is
   `PROPOSAL_MALFORMED`.
5. A choice that the facts do not allow is `PROPOSAL_INFEASIBLE` and does not reach the Ledger either. A result is
   returned only when no part is left. A part is worked on by a holder that can do it and escalated by one that
   cannot. It is delegated only to a slot below the holder that can do it, while the horizon has room for the child.
6. A task that is closed answers `TASK_CLOSED`. `WORK` stays local and returns `LOCAL_STEP`. Any other pair goes to the
   Ledger through `TaskHandoff.handoff`, with a proposal record attached as a `MODEL_PROPOSAL` evidence item.
7. The Ledger evaluates the handoff against the declaration, the grant and the task-handoff controls. Its decision is
   the outcome.

## What the Ledger checks

The connection in `reference-connection.json` is derived from the task-handoff connection. Its one material change
is that `TASK_DELEGATE`, `RESULT_RETURN` and `TASK_ESCALATE` require a `MODEL_PROPOSAL` item. The evidence resolver of
`ModelHandoff` checks that item without running the model. The record must be one the orchestrator holds, its bytes
must give the item's SHA-256, and the SHA-256 of the weights, the configuration and `wp_infer.py` must equal the pins
in `SHA256SUMS`. The list itself is refused whole, with `WEIGHTS_PIN` and before any task is opened, when a line is
not a lower-case SHA-256, two spaces, a printable ASCII path without spaces and a line feed, when a path is listed
twice, or when one of these files is not listed. The record's Ledger facts must equal the task's current state, its
menu must equal the menu the resolver computes itself, and the chosen pair must be the intent's action and recipient
and one that the record's facts allow. Every other item goes to the task-handoff resolver, and the declaration, the
grant and the controls apply as in the example. A handoff without the item, or with an item that fails any of these
checks, is refused and nothing is committed. A proposer that says nothing of its model, or says something that is not
ASCII text, is recorded with empty names, and its handoffs are refused like this. The record's digest is part of the
request hash. The Ledger's receipt is therefore bound by a hash to the record, and the record names the weights that
proposed the handoff.

## Limits

- The record states provenance. It is not a proof that these weights made the choice. That would need a signature
  over the record, which this release does not have. A proposer that claims the pinned identity is checked like the
  model, and the tests replace the model with random and hostile proposers that do exactly that.
- A `WORK` step never reaches the Ledger, so the Ledger's receipts cover handoffs only.
- Only rung 2 is embedded. Rung 1 (choosing the two evidence items of a handoff) is not, because its training
  candidates were eight records with decoys drawn by the data generator, and a live journal offers no such set. The
  model would work outside the distribution it was trained on. The work's rung-1 numbers do not carry over to this
  profile.
- The caller's facts steer the proposal and decide what it may be, and they are not checked against any Ledger record.
  A caller that says no part is left can have an unfinished task returned. The holder, the delegator, the depth and the
  remaining horizon are the Ledger's.
- A model can propose a step that the facts do not allow. On the 4 644 rows of the work's values slice seed 1 did so on
  113 and seed 2 on 13. One goal word of that slice, `trace`, was not in the training. With a word from the training in
  its place seed 1 did so on none and seed 2 on 12. The profile refuses such a word before it asks the model. Code
  refuses such a step as well, and the caller is left without a proposal.
- The order of the menu can change the choice. The same rows hold 916 states, and each was asked in every order of its
  menu. Seed 1 did not keep one choice in 2 of them and seed 2 in 3. The record holds the order the model was given.
- The models read one form of writing, and the profile makes their input itself in that form. In it both models are right
  on each of the 25 162 rung-1 rows and of the 23 951 rung-2 holdout rows of the work. With the JSON fields of the
  candidates in reverse order seed 1 is right on 21 577 of the rung-1 rows and seed 2 on 23 429. On rung 2 seed 1 then
  proposes a step that the facts do not allow on 1 038 rows and seed 2 on 43. With the fields of the facts in reverse
  order instead, they do so on 463 and on 4 092.
- The profile runs in the example's demonstration mode, with its synthetic signing key and local transport.
- The tokenizer splits words with Python's `\w`, which follows the running interpreter's Unicode database. Text
  outside ASCII could encode differently between Python versions. The menu and the facts this profile builds are
  ASCII.

## Agreement with the work's models

In the work's own environment the pure-Python inference was compared with the PyTorch models that produced the
work's numbers. Every choice agreed, 1 904 of 1 904 on the rung-1 exam for each seed and 23 951 of 23 951 on the
rung-2 holdout for each seed. The largest score difference was 2.4e-5 and the smallest gap between the first and
the second candidate was 0.78, so no choice is close to flipping. On these rows the choices of the work's models
therefore carry over to this profile. The work's values slice was not compared, and the work's counts of hand-offs
were measured on the family's own hand-off code, not on this profile. `paper-fixture.json` keeps 48 holdout rows with
the choices the work recorded for both seeds, and the tests check them.

## Same bytes on every platform

The scores are computed in IEEE-754 binary64. Every sum is an explicit loop from left to right (the built-in `sum()`
compensates rounding from Python 3.12 on), powers are products, and `exp` and `tanh` are built here from addition,
multiplication, division and `ldexp` rather than taken from the platform's math library. The safetensors file is
read with `struct`; no pickle is loaded. `paper-fixture.json` holds the SHA-256 of the exact score bytes for its
rows, and the tests also check that the process keeps subnormal numbers. The digests were first measured equal on
Windows ARM64 with Python 3.12 and on Linux x86-64 with Python 3.14; the CI matrix covers the other cells.

## Files

- [Inference](wp_infer.py) and [profile](weights_propose.py)
- [Reference connection](reference-connection.json) and its [builder](build_connection.py)
- Weights, configuration and vocabulary of the two seeds under `weights/`
- [Work's choices and score digests](paper-fixture.json)
- [Tests](test_weights_propose.py) and [source mutations](mutate_weights_propose.py)
- [Pinned digests](SHA256SUMS) and [profile requirements](requirements-profile.txt)

## Run

Run these from the package root.

```text
python -B -m unittest discover -s profiles/weights-propose -p "test_*.py" -v
python -B profiles/weights-propose/mutate_weights_propose.py --scratch <directory outside the package>
python -B profiles/weights-propose/build_connection.py --check
```

The mutation script breaks one fact at a time in a copy of the profile, the task-handoff example and the SDK, and
requires the test that names the fact to fail. It also fails when a test of the profile, or an extra-evidence test of
the example, fails under none of the mutations. The only exemption is the denormal probe, which checks the
interpreter and not the source.
