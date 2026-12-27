# Security policy

## Scope

This repository is a reference and conformance package. Its security-relevant
surface includes the reference engine (`sdk/python/nc25_universal_ledger.py`),
the WSGI adapter (`sdk/python/nc25_universal_adapter.py`), the state-witness
client, service and protected store (`sdk/python/nc25_state_witness.py` and
`tools/state_witness_service.py`), the OTCS bridge and outbox
(`sdk/python/nc25_otcs_bridge.py`), the JSON Schemas under `core/schemas/`,
and the wire contract in `protocol/universal-connection.openapi.yaml`.

The reference application adapter does not authenticate a calling principal.
The witness protocol does authenticate signed requests and pinned responses;
it does not authenticate application roles or judge admissibility. Production
identity, TLS termination, key custody, independent storage administration and
backup/restore authority remain deployment responsibilities. See STATE-WITNESS.md
and README "Boundary of the claim". Every outbox row carries a MAC under a key the
engine derives for the outbox. The MAC shows that a holder of the engine key formed
the content of the row, and not who stored it last. It therefore does not detect a row
restored to an earlier copy of its own, and it is no seal over a downstream receipt.

Reports about failure of the shipped witness authentication, freshness, CAS,
recovery or local rollback checks are in scope under their stated trust model.
Reports that require replacing trusted code, configured identities or keys,
rolling back the independent witness with local state, or compromising an
unshipped production identity/transport layer must state that prerequisite;
they do not demonstrate failure within the reference guarantee.

In scope are any input, ordering, or state under which a declared fail-closed
surface fails open; any path to a committed effect outside the granted action,
target, effect class, or scope; any single permit yielding two debits; any
recovery of gate geometry, sub-verdicts, or the authorization stage from the
coarse operator surface; and any object shape the JSON Schema layer and the
engine's semantic validation accept differently.

## Reporting a vulnerability

Report privately to research@petronus.eu. Please include the exact objects,
call order, field values, and the engine, schema, adapter, or test site your
report concerns, and a minimal reproduction against the shipped package. Do not
open a public issue for an unfixed vulnerability.

You can expect an acknowledgement within a reasonable period and a good-faith
effort to confirm, fix, and credit the report. Coordinated disclosure is
preferred.

## Verifying a release

Every shipped file except the manifest itself is bound by SHA-256 in
`PACKAGE-MANIFEST.json`; the manifest is excluded because it cannot carry its
own hash. What holds the manifest is the verifier rather than a second hash.
Its coverage check compares the declared set against the files actually
present, so a file added, removed, or renamed without updating the manifest is
reported. Three root-level directories are outside both the manifest and this
check, namely the repository directory `.git/` and the virtual-environment directories
`.venv/` and `venv/` that README names, so a file added inside one of them is
not reported. Outside the package, the manifest is held by the revision it was
committed in. The
NC2.5 core is bound by SHA-256, byte length, and line count in
`SOURCE-MANIFEST.json`. Run `python -B tests/run_acceptance.py` to verify the
package, and point `NC25_SOURCES_ROOT` at the core to verify the external-source
binding as well.
