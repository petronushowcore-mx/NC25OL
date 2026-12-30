# Local Spectrum observations

This example collects the supplied finite fixture checks of **all** Spectrum
(TECTONICA) layers from a locally installed checkout and associates the result
with a chosen Ledger registry record. It runs Spectrum's own root launcher
`tectonica.py`, which pins and checks the thirteen layers (XIV, XV,
Identity, PoA, Person, DoubleFibre, NCNC as submodule layers; DeltaE
as the NC25-Delta-E submodule; Crown2 and ProbeVI as root-bound tracked trees;
and the three Crown 2 source works Mirrors, Warrior III and Body IV as
submodules), prints one commit line per layer, and runs its eleven stitch
children in order — the XIV/XV pinned sources, Identity, PoA,
finite recomposition, Severance, Person, common control (Probe VI), Double
Fibre, NCNC, Delta E and Crown 2 connections. `ObservationSession` accepts an
existing trusted Ledger engine object and an exact connector ID; every layer's
result is interpreted and recorded separately. The command-line demo creates an
inactive synthetic document-release Ledger and runs the real Spectrum launcher.

## Scope and limits

The measured subject is Spectrum's supplied finite fixtures across all
thirteen pinned layers and the launcher's eleven connections. The association is local
context only. It does **not** show that those fixtures model the selected
Ledger declaration. `measurement_to_declaration` remains `NOT_EVALUATED`.

No declaration is activated, no grant or permit is issued, and no Ledger event,
reservation, debit or receipt is created. No network transport, scheduler or live
witness is connected. The report cannot be submitted as an execution request.

A successful report preserves Spectrum's separate transport claims. The supplied
pairing is `ANNIHILATING`, the demonstrated global class is nonzero, and full
Regime W remains `NOT_EVALUATED`. Collection timestamps are wall-clock observations,
not semantic expiry times, event-order proofs or structural time. Structural time
is `NOT_MEASURED`; semantic validity and deployment conditions C1-C4 are not proven.

Recomposition and Severance are root-local launcher adapters with no layer
repository of their own; their results are recorded as connections, and the thirteen
`LAYERS` entries each carry the stitch that reported them, or `null` for the
three Crown 2 source works, which the launcher pins and checks but no child
runs (XIV and XV share the `pinned_sources` child; Probe VI's result is the
`common_control_stitch` child; Delta E and Crown 2 run as the tenth and
eleventh children).

## Run

Use Python 3.11, 3.12 or 3.14 and Git. Obtain Spectrum separately under its own licence;
this package contains no Spectrum source. Supply a full Spectrum commit chosen
independently by the operator. All twelve repositories (the root and the eleven
submodule layers; Probe VI and Crown 2 are tracked trees of the root commit and
are checked inside it) must be clean, including ignored files, and every
submodule layer's revision must match the root commit's
gitlink. Hidden index flags are refused. Do not run this against an untrusted
repository, because its pinned Python program executes with the current user's
permissions.

Run this from the Ledger package root.

```text
python -B examples/spectrum_observation/spectrum_observation.py --spectrum-root <Spectrum checkout> --spectrum-revision <full approved commit> --output <new JSON file outside both source trees>
```

The output parent must exist, and existing files are never overwritten. Such a
command is refused with `OUTPUT_PARENT` or `OUTPUT_EXISTS` before the launcher starts. The JSON is
an observation artifact, not a portable verification token. The CLI prints that
its Ledger is synthetic; an application can construct `ObservationSession` with
its own engine instead, without changing the report's finite-fixture scope.

## Collection and receipt

The collector checks the selected revision, all thirteen layer pins (eleven gitlinks
and the Probe VI and Crown 2 tree pins) and every measured source file before and after
execution, namely the six XIV/XV harness modules, the launcher program (`tectonica.py`
and its eleven stitch children), the entry file each layer must supply, and the
modules of Delta E and Crown 2 that their stitches start from. The report gives each
of these files a digest of its own. What they load in turn is held by the pinned
revisions and the clean checkout alone. It
checks the thirteen `NAME_COMMIT` header lines against the pinned revisions, the
six module paths and byte digests reported by Spectrum's first child, the exact
scenario and control-name sets, the limited transport verdict, and every later
connection's named check rows, teeth counts and final marker lines; the Delta E
and Crown 2 children must each print their single JSON report with the pinned
contract (Delta E's selected action, Crown 2's schema, its thirteen source
bindings and its observer reports). A malformed successful output is refused. Children
that report the digests of their own consumed sources (`source_provenance` in
Identity, PoA, recomposition, Person and Double Fibre, `person_source_sha256`,
the probe/poa pair in common control, and `NCNC_SOURCE_SHA256` /
`PoA_SOURCE_SHA256` in NCNC) are compared against the digests this collector
measured before the run, and a mismatch refuses that layer with `SOURCE_MISMATCH`.
Severance (teeth only), pinned_sources (already bound by the SOURCE_PROVENANCE
line) and the Delta E / Crown 2 children (which bind revisions, not hashes)
report no source hashes to compare. A measured file that the checkout lacks gives
`SOURCE_MODULE` before the launcher starts. A named launcher or stitch refusal becomes
`REFUSED` with the refusal's reason code; an incomplete run or unclassified
process failure becomes `NOT_MEASURED`. Both remain non-executable.

A pinned commit may have a trajectory observer, `trajectory_stitch.py` with the modules
below `layers/Trajectory/`. Each Python file that the commit has there gets a digest under its
path. The Crown 2 child then prints one more line, a report with the schema
`spectrum.trajectory.v1`. The collector requires that line from such a commit and
refuses it from any other with `OUTPUT_TAIL`. Spectrum `v00.13.02`, which the recorded
runs use, has no such observer. The report has to name the thirteen commits, the mode
`retained` and the choice `FAR`, and to repeat the snapshot and the epoch of the Crown 2
report above it. It begins with the stages `mary`, `mirrors`, `dynamics`, `witness` and `body`,
in this order. The third has to say that every decision is viable. The witness stage has to
have at least one branch and to say that `release` is `false`. A commit may have later stages
behind these five. The collector does not know what they say and keeps them as they are. Each
stage from the witness on has to be available, and no stage at all may say that it releases
something.
Any other report is refused with `CONNECTION_RESULT`. The whole report is kept as
`facts.trajectory`, and its exact bytes are measured under `facts.connections.trajectory_stitch`,
so that a later step can cite this observation for what it takes from it. The observer works
on finite models, and the collector does not repeat their arithmetic. An order in which it
renews witnesses is no permission to renew one.

The live session keeps its report digest outside the report. `receive(raw)`
accepts only the exact bytes produced by that session, once, while its source
snapshot and Ledger registry projection still match. A different session cannot
reuse the report. The session stays attached to the engine object provided by
the caller; a report cannot select another engine. An unchanged registry projection
is not a proof that every internal engine field is unchanged.

The caller must serialize session use and keep the trusted checkout quiescent.
The before/after checks are not a filesystem lock, so a concurrent change followed
by restoration is outside this example's guarantee. The 900-second launcher
timeout bounds the single direct child that runs all eleven stitches in sequence. The output size check happens after capture and is
not a hostile-process memory limit. Durable replay protection, remote identity,
trusted clock attestation and a proof mapping actual deployment objects to these
fixtures require separate implementations. Saving and reopening JSON does not
repeat the live receipt checks.

## Checks

```text
python -B -m unittest discover -s examples/spectrum_observation -p "test_*.py" -v
python -B examples/spectrum_observation/mutate_spectrum_observation.py --scratch <directory outside the package>
```

The offline tests use synthetic process output and controlled source-state probes.
Source mutations run only in temporary copies and require the designated test to
fail first in the full ordered suite. A real Spectrum checkout is a separate
integration prerequisite; offline CI does not certify its presence or its results.

## Compatibility

The report keeps the `nc25ol-spectrum-observation/v1` format string, but the
`facts` object changed shape with the all-layer coverage. `layers` and
`connections` now record per-connection byte counts and SHA-256 digests, and a
refused or incomplete launch records per-layer `VERIFIED` / `REFUSED` /
`NOT_MEASURED` results instead of empty facts. The report's binding fields
(source pins, digests, association, `measurement_to_declaration`,
non-executability) are unchanged. The companion release example's manifest and
result formats moved from v2 to v3; see its README.
