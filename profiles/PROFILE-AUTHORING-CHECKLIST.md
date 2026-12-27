# Domain Profile Authoring Checklist

Use this checklist before sealing a profile.

## Expressibility boundary

- The domain can be represented by a closed action alphabet, declared effect
  classes, boolean control results, non-negative integer resource claims,
  typed evidence, and the existing role-separated runtime contract.
- If that representation would erase a material domain fact or weaken a
  fail-closed rule, stop and design a new reviewed schema version.
- Do not infer admission from similarity to the banking or document-release
  examples.

## Domain typing

- Every action has one stable identifier.
- Every action maps to exactly one declared effect class.
- Every instance declaration maps each selected action to a non-empty subset
  of its declared target systems; no action-target pair is inferred from two
  independent allowlists.
- Every referenced effect class exists.
- Every required resource exists in the resource catalog.
- No duplicate action, effect, resource, control, or evidence identifier exists.
- The zero-cost fallback action exists, has no required resource claim, and maps
  to a non-mutating effect class.
- Every action whose effect class mutates external state has a positive
  structural cost; the engine refuses a free one with
  `EFFECTFUL_ACTION_ZERO_COST`.
- An action that opens an obligation may hold escrow (`structural_escrow`) for
  the action that discharges it, which draws on the escrow
  (`draws_on_escrow`). Both mutate external state, no action does both, the
  fallback does neither, and every held amount equals every drawing cost. The
  profile, and each declaration over the actions it selects, has holders if
  and only if it has drawers. The escrow covers a discharge at the structural
  gate only while each obligation has at most one discharge in flight and one
  committed. A revision carries the escrow whole. The close is refused while a
  discharge permit is live, and it needs a successor that declares a structural
  capacity of at least the escrow carried and selects a discharge at a cost no
  higher than here. A successor profile that prices a discharge higher can
  therefore take over only when no escrow is left to carry. The engine's
  `close_for_revision` holds a close to this, and the registry called directly
  does not.

## Controls and evidence

- Required prerequisites are complete and objectively testable.
- Control coverage is checked in both directions, and the two directions are
  different obligations. Every clean reading must correspond to an admitted
  transition. This is the safety obligation, and it is needed only for the
  transitions the connector can actually reach. A detector that cannot see a
  prohibited transition returns a clean reading that certifies nothing (The
  Physics of Abstraction, §5; The Double Fibre of Verification, one-sided
  domination on the reachable support). Every admitted transition should also
  read clean. This second direction guards against false refusals, which the
  fixed fail-closed posture does not otherwise address. This package has no distinct forbidden-effect
  declaration type, and a prohibited action, effect, or target is expressed by
  omission from the declaration's admissible scope (refused as
  `ACTION_OUT_OF_SCOPE` / `EFFECT_OUT_OF_SCOPE` / `TARGET_OUT_OF_SCOPE`),
  and a prohibited condition within an admitted action is expressed by a
  hard-block or manual-review flag. Confirm every transition the domain
  forbids is caught by one of these surfaces; the distinct-type obligation of
  the NC2.5 core (crosswalk `CORE-EFFECT-SPACE`) remains with the core.
- Hard blocks are distinct from manual-review flags.
- Manual-review flags never produce `ALLOW`.
- Every action is covered by at least one evidence requirement.
- Evidence types name immutable evidence, not reusable credentials.
- `failure_posture` contains exactly `missing_required_data: REFUSAL` and
  `ambiguity: MANUAL_REVIEW`; these are protocol-fixed mirrors, not profile
  choices.
- The declaration does not carry an instance-level `failure_posture` override.
- Connector-supplied evidence status, control flags and ambiguity flags are
  treated as untrusted claims, never as authority.
- The production evaluator resolves evidence through approved authoritative
  systems, verifies provenance and hashes, and derives prerequisite,
  hard-block, manual-review and ambiguity results inside its own trust boundary.
- Resolved evidence and derived controls are bound to the exact request and
  current-state anchor before the gate runs.
- The current-state anchor is a value that never recurs, such as the head of a
  hash chain, and the downstream system checks it with a compare-and-swap. The
  engine only compares the executor's anchor with the sealed one; it does not
  retire an anchor after a commit.

## Structural budget

- The declaration enforces a non-negative integer `capacity`; it does not
  encode or validate the origin of that capacity. A configured threshold alone
  does not establish the system's actual exhaustion capacity.
- Any empirical calibration or load model, including its evidence and limits,
  must be identified and verified in an external governance record. This
  package does not bind that record in the declaration schema.
- Every declaration states its revision. The genesis has index 0 and no
  predecessor and fixes the revision budget; a successor names the closed
  head and takes the next index under the same budget. With the lineage
  registry a successor starts with at most the structural capacity its
  predecessor carried and with the escrow it carried, which the successor must
  declare the capacity to hold; a new version is not a fresh budget, and without
  one shared registry a new genesis is. Open obligations delay a revision to a
  smaller successor until enough of them are discharged.

## Mapping witness

- The witness covers every action and effect class.
- The method explains the action-to-effect and effect-to-control mapping.
- The witness cites immutable evidence references and hashes.
- Similarity to another connector is not used as proof.
- The witness hash is calculated over the canonical object
  `{mapping_witness, profile_id, domain_name}`, with `witness_hash` omitted from
  the witness, using `mapping_witness_hash` in the engine. A witness copied into
  another profile therefore fails until it is hashed for that profile.

## Interface separation

- The reference runtime enforces role-scoped calls and a non-mutating
  observer projection. The declaration does not name or verify distinct
  governance, operator, executor, architect, or observer services.
- Operator inputs and outputs exclude boundary geometry, margins, thresholds,
  sub-verdicts, reason vectors, statistics, and architect trace.
- A deployment must establish service separation and protect profile,
  declaration, gate, and architect storage outside this schema.

## Change and registry policy

- Material changes require a new version and hash.
- Live gate override is disabled.
- The NC2.5 core obligation against unlimited micro-revision
  (crosswalk `A53-A59-REVISION`) is held by the lineage registry
  (`DeclarationLineage`), which admits only the next revision within the genesis
  budget, after the predecessor was closed, carrying at most the predecessor's
  free structural capacity and, apart from it, its escrow of obligations still
  open, and refuses a second genesis for the same
  connector. Working mode keeps the registry in its witnessed state bundle;
  demonstration mode may omit it. Without it only a genesis
  declaration activates, and nothing stops another genesis for the same
  connector in another engine; the counter binds only the declarations admitted
  through one shared registry. A deployment uses that one registry for every
  engine of the connector, or enforces revision finiteness in its own
  governance layer.
- The shared registry carries only the closed registry record, which holds its schema
  version, the connector identifier, the profile and declaration identifiers,
  versions and hashes, the core anchor, status, activation time, the revocation
  flag, the local ledger head hash and the latest receipt root.
- Raw intent, evidence, personal data, reusable credentials, gate internals,
  and control-plane configuration are forbidden from the registry.

## Production evidence

- Workload identity and mTLS trust chain.
- KMS/HSM custody, rotation, and revocation.
- Versioned signature envelope with algorithm, key identifier, and signature
  bytes.
- Trusted time and drift monitoring.
- Durable idempotency and reservations.
- Authoritative evidence resolvers and independently derived control results.
- Downstream atomicity or a verified compensation boundary.
- Append-only or WORM retention and restore evidence.
- Positive and negative connection tests.

## Local validation

JSON Schema validation is a mandatory ingress gate; the engine command below is
semantic validation only. The shipped conformance suite exercises both layers
and reports `NOT_RUN`, never a pass, when its schema libraries are absent.

Run these from the package root.

```text
python -B tests/test_contract_conformance.py
python -B -c "import sys; sys.path.insert(0, 'sdk/python'); from nc25_universal_ledger import load_json, validate_profile; validate_profile(load_json(sys.argv[1])); print('PROFILE_VALID')" profiles/banking/bank-profile.json
```

## Control-class disjointness

- [ ] `required_prerequisite_ids`, `hard_block_flag_ids`, and `manual_review_flag_ids` are pairwise disjoint.
- [ ] Moving an identifier between classes is treated as a profile revision and rebinding event.
- [ ] No name in `roles.forbidden_operator_fields` is the identifier of a control or a resource, a scope dimension, or a field of the intent. The validator accepts such a profile, and the engine then refuses every intent that carries the name with `OPERATOR_GATE_DATA_FORBIDDEN`.
- [ ] No name in `registry_policy.forbidden_fields` is a field of the closed registry record. The validator accepts such a profile, and every registry read then answers `REGISTRY_DATA_EXPANSION`.
