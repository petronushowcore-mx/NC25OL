# Declaration fields

The schema's fixed declaration fields are classified below. G means a runtime
refusal or budget; B means validated identity, integrity or projection binding.
A required-key name or whole-object hash alone does not count as a consumer.
Variable-key maps count at their declared parent field.

| Declaration field | Decision | Engine reference | Limit |
|---|---|---|---|
| `schema_version` | retain B | `sdk/python/nc25_universal_ledger.py:1359`, found by `declaration["schema_version"] != "1.0.0"` | fixed wire version |
| `declaration_id` | retain B | `sdk/python/nc25_universal_ledger.py:1361`, found by `_require_identifier(declaration["declaration_id"]` | validated declaration identity |
| `declaration_version` | retain B | `sdk/python/nc25_universal_ledger.py:1362`, found by `_require_version(declaration["declaration_version"]` | version syntax and binding; no revision budget |
| `created_at` | retain B | `sdk/python/nc25_universal_ledger.py:1363`, found by `parse_utc(declaration["created_at"])` | ordering only; not a trusted clock |
| `effective_from` | retain G | `sdk/python/nc25_universal_ledger.py:1364`, found by `parse_utc(declaration["effective_from"])` | effective window |
| `expires_at` | retain G | `sdk/python/nc25_universal_ledger.py:1365`, found by `parse_utc(declaration["expires_at"])` | expiry window |
| `core_anchor.file_name` | retain B | `sdk/python/nc25_universal_ledger.py:1368`, found by `_validate_core_anchor(declaration["core_anchor"])` | whole anchor equals the core tuple, or that of an earlier release in a state it activated |
| `core_anchor.core_version` | retain B | `sdk/python/nc25_universal_ledger.py:1368`, found by `_validate_core_anchor(declaration["core_anchor"])` | whole anchor equals the core tuple, or that of an earlier release in a state it activated |
| `core_anchor.doi` | retain B | `sdk/python/nc25_universal_ledger.py:1368`, found by `_validate_core_anchor(declaration["core_anchor"])` | whole anchor equals the core tuple, or that of an earlier release in a state it activated |
| `core_anchor.sha256` | retain B | `sdk/python/nc25_universal_ledger.py:1368`, found by `_validate_core_anchor(declaration["core_anchor"])` | whole anchor equals the core tuple, or that of an earlier release in a state it activated |
| `profile_binding.profile_id` | retain B | `sdk/python/nc25_universal_ledger.py:1378`, found by `binding["profile_id"] != profile["profile_id"]` | profile identity binding |
| `profile_binding.profile_version` | retain B | `sdk/python/nc25_universal_ledger.py:1380`, found by `binding["profile_version"] != profile["profile_version"]` | profile version binding |
| `profile_binding.profile_hash` | retain B | `sdk/python/nc25_universal_ledger.py:1382`, found by `_require_sha256(binding["profile_hash"]` | profile byte digest binding |
| `connector.connector_id` | retain G | `sdk/python/nc25_universal_ledger.py:1391`, found by `_require_identifier(connector["connector_id"]` | connector identity and routing |
| `instance_scope.action_ids` | retain G | `sdk/python/nc25_universal_ledger.py:1409`, found by `scope["action_ids"]` | allowlisted actions |
| `instance_scope.effect_class_ids` | retain G | `sdk/python/nc25_universal_ledger.py:1410`, found by `scope["effect_class_ids"]` | allowlisted effect classes |
| `instance_scope.target_system_ids` | retain G | `sdk/python/nc25_universal_ledger.py:1411`, found by `scope["target_system_ids"]` | allowlisted targets |
| `instance_scope.action_target_bindings` | retain G | `sdk/python/nc25_universal_ledger.py:1418`, found by `scope["action_target_bindings"]` | action-to-target restriction |
| `instance_scope.scope_constraints` | retain G | `sdk/python/nc25_universal_ledger.py:1434`, found by `scope["scope_constraints"]` | named scope dimensions |
| `structural_budget.capacity` | retain G | `sdk/python/nc25_universal_ledger.py:1454`, found by `structural["capacity"]` | finite structural capacity; a successor's is capped by the capacity its predecessor carried, and a close that carries escrow names only a successor whose capacity holds it |
| `revision.revision_index` | retain G | `sdk/python/nc25_universal_ledger.py:4533`, found by `self.declaration["revision"]["revision_index"]` | the lineage position. Working mode requires the protected registry, explicit demonstration mode alone permits genesis without it, and successors follow the closed head |
| `revision.predecessor_declaration_hash` | retain G | `sdk/python/nc25_universal_ledger.py:4545`, found by `self.declaration["revision"]["predecessor_declaration_hash"]` | the closed lineage head that names this declaration as its successor |
| `revision.revision_budget` | retain G | `sdk/python/nc25_universal_ledger.py:4544`, found by `self.declaration["revision"]["revision_budget"]` | finite revision count fixed by the genesis; a head at the budget cannot be closed |
| `resource_limits[].resource_id` | retain G | `sdk/python/nc25_universal_ledger.py:1493`, found by `limit["resource_id"]` | catalogue resource identity |
| `resource_limits[].max_per_intent` | retain G | `sdk/python/nc25_universal_ledger.py:1497`, found by `limit["max_per_intent"]` | per-intent limit |
| `resource_limits[].max_committed_per_window` | retain G | `sdk/python/nc25_universal_ledger.py:1501`, found by `limit["max_committed_per_window"]` | window commitment limit |
| `resource_limits[].window_seconds` | retain G | `sdk/python/nc25_universal_ledger.py:1505`, found by `limit["window_seconds"]` | window length |
| `governance.approval_owner_id` | retain G | `sdk/python/nc25_universal_ledger.py:4503`, found by `self.declaration["governance"]["approval_owner_id"]` | declaration activation actor; also a permitted grant revoker |
| `governance.authority_issuer_id` | retain G | `sdk/python/nc25_universal_ledger.py:4899`, found by `self.declaration["governance"]["authority_issuer_id"]` | grant issuer actor |
| `governance.revision_authority_ids` | retain G | `sdk/python/nc25_universal_ledger.py:1538`, found by `governance["revision_authority_ids"]` | grant revokers; no revision permission |
| `governance.no_live_gate_override` | retain B | `sdk/python/nc25_universal_ledger.py:1539`, found by `governance["no_live_gate_override"] is not True` | constant true; no external governance proof |
| `interfaces.off_limits_system_ids` | retain B | `sdk/python/nc25_universal_ledger.py:1552`, found by `interfaces["off_limits_system_ids"]` | declaration consistency only, since targets are allowlisted and the list adds no runtime refusal |
| `mapping_witness_binding.witness_id` | retain B | `sdk/python/nc25_universal_ledger.py:1566`, found by `witness_binding["witness_id"] != profile["mapping_witness"]["witness_id"]` | mapping witness identity binding |
| `mapping_witness_binding.witness_hash` | retain B | `sdk/python/nc25_universal_ledger.py:1569`, found by `witness_binding["witness_hash"]` | mapping witness digest binding |

The following 17 former declaration leaves are removed from the candidate
schema and supplied declarations. Their former checks established format only,
not the external property suggested by their names.

- `predecessor_declaration_hash`
- `connector.workload_identity_issuer`
- `connector.environment_ids`
- `structural_budget.selector_id`
- `structural_budget.unit`
- `structural_budget.provenance`
- `governance.profile_owner_id`
- `governance.declaration_owner_id`
- `governance.change_process_ref`
- `interfaces.governance_service_id`
- `interfaces.operator_service_id`
- `interfaces.executor_service_id`
- `interfaces.architect_store_id`
- `interfaces.observer_projection_id`
- `evidence_refs[].evidence_type`
- `evidence_refs[].ref`
- `evidence_refs[].sha256`

The candidate intentionally retires the following nine format-only
engine refusal codes together with those fields. These retirements are recorded
separately from runtime wire observations and the remaining engine witness debt.

- `DECLARATION_EVIDENCE`
- `ENVIRONMENT_IDS`
- `INTERFACE_ID`
- `INTERFACE_ROLE_OVERLAP`
- `PREDECESSOR_HASH`
- `SELECTOR_ID`
- `STRUCTURAL_PROVENANCE`
- `STRUCTURAL_UNIT`
- `WORKLOAD_IDENTITY_ISSUER`

The baseline also preserves a historical wire-observation gap for
`EXECUTION_BINDING_MISMATCH`. This code still has an engine assertion; that
does not establish that it crossed the adapter's translation path. The engine
guards `OBSERVER_EXPORT_ENGINE` and `OBSERVER_EXPORT_SIGNER` remain present but
unwitnessed by the recorded suites. They are retained as witness debt, not
retired codes or a claim of complete coverage.

Schema-invalid POST bodies are refused as `BODY_SCHEMA` with the field path
before domain validation. The recorded runtime therefore no longer constructs
45 former wire refusals from those invalid bodies. This ingress policy change
does not retire the published engine vocabulary or replace its domain guards.
The baseline retains the earlier loss record and its original explanation
alongside this separately stated wire-observation change.

The registry retains 16 fixed fields. Its `status` domain is `DRAFT`,
`ACTIVE` and `SUPERSEDED`, the only states created and restored by the engine;
`SUPERSEDED` follows `close_for_revision`. `revoked` reports whether any grant
was revoked; it is not a connector-level `REVOKED` state.

`predecessor_declaration_hash` left the declaration in 01.09.03 as a
format-only leaf. It returns in 01.09.04 under `revision`, with a runtime
consumer. Activation checks it, with `revision_index` and `revision_budget`,
against the lineage registry (`DeclarationLineage`), which refuses a second
genesis for a connector, admits a successor only after its predecessor was
closed for it, bounds the number of revisions and caps the successor's
structural capacity at the capacity the predecessor carried.

| Registry field | Decision | Engine reference |
|---|---|---|
| `schema_version` | retain projection | `sdk/python/nc25_universal_ledger.py:6685`, the key `"schema_version":` in `registry_record` |
| `connector_id` | retain projection | `sdk/python/nc25_universal_ledger.py:6686`, the key `"connector_id":` in `registry_record` |
| `profile_id` | retain projection | `sdk/python/nc25_universal_ledger.py:6687`, the key `"profile_id":` in `registry_record` |
| `profile_version` | retain projection | `sdk/python/nc25_universal_ledger.py:6688`, the key `"profile_version":` in `registry_record` |
| `profile_hash` | retain projection | `sdk/python/nc25_universal_ledger.py:6689`, the key `"profile_hash":` in `registry_record` |
| `declaration_id` | retain projection | `sdk/python/nc25_universal_ledger.py:6690`, the key `"declaration_id":` in `registry_record` |
| `declaration_version` | retain projection | `sdk/python/nc25_universal_ledger.py:6691`, the key `"declaration_version":` in `registry_record` |
| `declaration_hash` | retain projection | `sdk/python/nc25_universal_ledger.py:6692`, the key `"declaration_hash":` in `registry_record` |
| `core_anchor.core_version` | retain projection | `sdk/python/nc25_universal_ledger.py:6694`, the key `"core_version":` in `registry_record` |
| `core_anchor.doi` | retain projection | `sdk/python/nc25_universal_ledger.py:6695`, the key `"doi":` in `registry_record` |
| `core_anchor.sha256` | retain projection | `sdk/python/nc25_universal_ledger.py:6696`, the key `"sha256":` in `registry_record` |
| `status` | retain projection | `sdk/python/nc25_universal_ledger.py:6698`, the key `"status":` in `registry_record` |
| `activated_at` | retain projection | `sdk/python/nc25_universal_ledger.py:6699`, the key `"activated_at":` in `registry_record` |
| `revoked` | retain projection | `sdk/python/nc25_universal_ledger.py:6700`, the key `"revoked":` in `registry_record` |
| `ledger_head_hash` | retain projection | `sdk/python/nc25_universal_ledger.py:6701`, the key `"ledger_head_hash":` in `registry_record` |
| `latest_receipt_root` | retain projection | `sdk/python/nc25_universal_ledger.py:6702`, the key `"latest_receipt_root":` in `registry_record` |

A seal in this package fixes bytes. The profile, declaration, permit and
event hashes show that an object has not changed since it was hashed. A seal
does not show that an object existed before an event. Precedence needs an
ordered record outside the object; for a declaration that record is the
`DECLARATION_ACTIVATED` event of the local chain, and for a published file an
independent timestamp. A self-declared flag such as `frozen_before_event` is a
format check by the rule that retired the fields above.

The same rule applies to the intent. `payload_hash` and
`history_summary_hash` are checked by the engine for SHA-256 form only and
enter the whole-object request hash; no engine decision reads them. The permit
body carries `state_anchor_hash` and `payload_hash` but no history field, so the
history reaches the permit only through its request hash. The OTCS bridge and
the local document gateway bind both fields to their own operation; an
integration without such a binding gets no history check from the engine.

The inventory check rejects a new unclassified schema leaf before checking
source anchors. A source anchor proves that a field reaches a named code path;
behavioral suites must separately establish refusal and binding semantics.
It does not attest external issuer identity, a trusted clock, service existence,
evidence dereference, or authorization to revise a declaration.
