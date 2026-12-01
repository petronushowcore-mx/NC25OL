"""Local Spectrum observations associated with a Ledger context, never permits.

The collector runs Spectrum's own root launcher ``tectonica.py``: it pins and
checks all thirteen layers (XIV, XV, Identity, PoA, Person, ProbeVI,
DoubleFibre, NCNC, DeltaE, Crown2 and the three Crown 2 source works), prints
one commit line per layer, and then runs its eleven stitch children in order.
Every layer's result is interpreted and recorded separately.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

ROOT = Path(os.environ.get("NC25_LEDGER_ROOT", Path(__file__).resolve().parents[2])).resolve()
sys.path.insert(0, str(ROOT / "sdk/python"))
from nc25_universal_ledger import canonical_json

# The thirteen layers the TECTONICA launcher pins, in the order its header prints.
LAYERS = ("XIV", "XV", "Identity", "PoA", "Person", "ProbeVI", "DoubleFibre", "NCNC",
          "DeltaE", "Crown2", "Crown2-Mirrors", "Crown2-WarriorIII", "Crown2-BodyIV")
# Layers pinned by a root gitlink.
SUBMODULE_LAYERS = ("XIV", "XV", "Identity", "PoA", "Person", "DoubleFibre", "NCNC",
                    "DeltaE", "Crown2-Mirrors", "Crown2-WarriorIII", "Crown2-BodyIV")
# Layers pinned by the root commit as ordinary tracked trees.
TRACKED_LAYERS = ("ProbeVI", "Crown2")
MODULES = {
    "finite": "layers/XIV/harness/finite_state_harness.py",
    "bc": "layers/XIV/harness/beck_chevalley_check.py",
    "robust": "layers/XIV/robustness-companion/harness/robustness_harness.py",
    "graph": "layers/XV/harness/graph_hodge.py",
    "nest": "layers/XV/harness/nestability.py",
    "core": "layers/XV/harness/core_reduction.py",
}
# The root program the launcher runs: the direct child plus its eleven children
# and the adapter modules those children import. All paths are in the pinned
# Spectrum root repository.
LAUNCHER_MODULES = {
    "runner": "tectonica.py",
    "pinned_sources": "pinned_sources.py",
    "identity_stitch": "identity_stitch.py",
    "poa_stitch": "poa_stitch.py",
    "recomposition_stitch": "recomposition_stitch.py",
    "severance_stitch": "severance_stitch.py",
    "person_stitch": "person_stitch.py",
    "person_adapter": "person_adapter.py",
    "common_control_stitch": "common_control_stitch.py",
    "controlled_adapter": "controlled_adapter.py",
    "double_fibre_stitch": "double_fibre_stitch.py",
    "ncnc_stitch": "ncnc_stitch.py",
    "ncnc_adapter": "ncnc_adapter.py",
    "deltae_stitch": "deltae_stitch.py",
    "crown2_stitch": "crown2_stitch.py",
}
# Every layer file the launcher executes or reads. The ProbeVI certificate is
# pinned with its harness although the launcher does not read it: the owner's
# rule is that every harness file shipped with an executed companion is pinned.
LAYER_MODULES = {
    "xiv_stitch": "layers/XV/harness/xiv_stitch.py",
    "identity_switch": "layers/Identity/harness/switch_transport.py",
    "identity_verify": "layers/Identity/harness/emergence_verify.py",
    "identity_certificate": "layers/Identity/harness/emergence_certificate.json",
    "poa_seam": "layers/PoA/harness/seam_audit.py",
    "person_harness": "layers/Person/person_harness.py",
    "probe_vi": "layers/ProbeVI/harness/probe_vi.py",
    "probevi_certificate": "layers/ProbeVI/harness/certificate.json",
    "double_fibre_audit": "layers/DoubleFibre/harness/double_fibre_audit.py",
    "deltae_self_observation": "layers/DeltaE/self_observation/spectrum_observation.py",
    "crown2_entry": "layers/Crown2/crown2.py",
    "crown2_adapter": "layers/Crown2/adapter.py",
    "crown2_composition": "layers/Crown2/composition.py",
    "crown2_poa_paths": "layers/Crown2/poa_paths.py",
    "mirrors_document": "layers/Crown2-Mirrors/Mirrors-of-Whole-Trajectories.md",
    "warrior_document": "layers/Crown2-WarriorIII/README.md",
    "body_document": "layers/Crown2-BodyIV/Body-IV-EN.md",
    "ncnc_core": "layers/NCNC/harness/ncnc/core.py",
    "ncnc_access": "layers/NCNC/harness/ncnc/access.py",
    "ncnc_control": "layers/NCNC/harness/ncnc/control.py",
    "ncnc_scenarios": "layers/NCNC/harness/ncnc/scenarios.py",
}
# The launcher's eleven children in run order, mapped to the layers whose result
# each child reports. Recomposition and Severance are root-local adapters with
# no layer of their own; they are recorded as connections, not layers.
CONNECTIONS = (
    ("pinned_sources", ("XIV", "XV")),
    ("identity_stitch", ("Identity",)),
    ("poa_stitch", ("PoA",)),
    ("recomposition_stitch", ()),
    ("severance_stitch", ()),
    ("person_stitch", ("Person",)),
    ("common_control_stitch", ("ProbeVI",)),
    ("double_fibre_stitch", ("DoubleFibre",)),
    ("ncnc_stitch", ("NCNC",)),
    ("deltae_stitch", ("DeltaE",)),
    ("crown2_stitch", ("Crown2",)),
)

# Per-child output contracts for the two JSON-report children. Their whole
# section is one JSON line; the marker is None and the walker decodes it.
DELTAE_KEYS = {"acting_mask", "selected"}
CROWN2_SCHEMA = "spectrum.crown2.v1"
# Exact row contracts of the children that print named check rows.
RECOMPOSITION_CHECKS = (
    "actual_source_burden", "excision_breaks_route", "fold_preserves_burden",
    "fold_preserves_declared_span", "donor_changes_pattern",
    "reachable_route_can_exhaust_budget", "port_contract_rejects",
    "attachment_mapping_rejects", "observation_preserved_loss_unknown",
    "real_xiv_xv_ie", "route_loss_not_global_non_nestability",
    "graph_contract_refuses_invalid", "declared_horizon_enforced",
    "strict_budget_boundary", "trajectory_order_not_aggregate",
    "report_trace_is_derived",
)
SEVERANCE_CHECKS = (
    "exact_budget_boundary", "loss_distinct_from_unknown", "capacity_excision_profile",
    "ambiguity_without_function_loss", "determinate_negative_is_decidable",
    "model_edge_loss_despite_observation_admit", "honest_prefix_excision_preserved",
    "posterior_uses_declared_prior", "reconstruction_on_whole_class",
    "zero_prior_refused", "mean_binding_is_prior_weighted",
)
PERSON_CHECKS = (
    "ORDERED_WINDOWS", "COMPLETE_PATH", "SELECTED_NOT_EXISTENTIAL", "EXACT_PREFIX",
    "FINAL_WHOLE", "CROSSING_PAIR", "FIXED_CAPACITY", "ADMISSIBLE_BASELINE",
)
NCNC_CHECKS = (
    "CASE_BOUND_CONTEXT", "RECURRENCE_ROOTS", "JOINT_CATALOGUE",
    "LOST_CONTEXT_COLLISION", "DUPLICATE_CONTEXT_REFUSED", "WEAR_ACCUMULATION",
    "WEAR_CAUSAL_SUPPORT",
)
# Per-child output contract after the pinned_sources section:
# (row prefix and ids or None, teeth line or None, final marker line).
# Children with a JSON report start their section with "{"; that boundary is
# asserted by interpret().
CONNECTION_CONTRACTS = {
    "identity_stitch": (None, None,
        "IDENTITY_CONNECTION: PASS (4 finite schedules; window accounting and boundary IE)"),
    "poa_stitch": (None, None,
        "POA_CONNECTION: PASS (27 histories; three declared observation audits)"),
    "recomposition_stitch": (("ok ", RECOMPOSITION_CHECKS), "teeth: 16/16",
        "RECOMPOSITION_CONNECTION: PASS (16 checks; finite declared chain interfaces)"),
    "severance_stitch": (("ok ", SEVERANCE_CHECKS), None, "teeth: 11/11"),
    "person_stitch": (("PASS ", PERSON_CHECKS), "teeth: 8/8",
        "PERSON_CONNECTION: PASS (finite selected-route interpretation)"),
    "common_control_stitch": (None, None, "COMMON_CONTROL_CONNECTION: PASS"),
    "double_fibre_stitch": (None, None, "DOUBLE_FIBRE_CONNECTION: PASS"),
    "ncnc_stitch": (("ok ", NCNC_CHECKS), None, "NCNC CONTEXT: 7/7; first_red=-"),
    "deltae_stitch": (None, None, None),
    "crown2_stitch": (None, None, None),
}
SCENARIOS = {
    "SIMPLE", "SELF_LOOP", "REPEATED_EDGE", "NU_NOT_BUDGET_RESPECTING",
    "ZERO_COST_MOTION", "EXPLICIT_WINDOW_SELECTOR", "SEALED_CORE",
    "NO_ADMISSIBLE_MOTION", "SINGLETON_REJECTED", "PARALLEL_REFUSAL",
    "INFINITE_CAPACITY_REFUSAL", "PAIRING_IS_NOT_GLOBAL_CLASS",
    "TREE_GLOBAL_CLASS_ZERO", "NONZERO_EXACT_CLASS_ZERO", "NONZERO_PERIOD_CLASS",
}
CONTROL_IDS = {
    "map_missing_state", "map_foreign_state", "map_not_monic", "missing_image_edge",
    "image_outside_K", "wrong_Adm_mode", "nonpath_in_lower_Adm", "missing_admissible_window",
    "foreign_adapter_type", "extra_admissible_recombination", "negative_lower_burden",
    "nonunit_nonnegative_burden", "unused_upper_structure_survives", "extra_lower_state",
    "extra_lower_edge", "lower_does_not_exhaust", "count_distinct_edges_not_traversals",
    "upper_joint_exhaustion", "fractional_lower_capacity", "burden_evaluator_never_crosses",
    "burden_evaluator_overshoots", "upstream_m_IE_wrong_value", "upstream_ie_verdict_wrong_value",
    "foreign_cochain_edge", "inexact_cochain", "unrelated_crash_is_not_a_model_refusal",
    "shared_window_generator_omits_singleton", "positive_controls_survive_mutations",
}
MEASURED_SUBJECT = "TECTONICA_ALL_LAYERS_SUPPLIED_FINITE_FIXTURES"
HEADER_LINES = len(LAYERS)
PINNED_SPAN = (HEADER_LINES, HEADER_LINES + 48)
MAX_OUTPUT = 1024 * 1024
# The launcher runs eleven finite stitch children in sequence. The timeout
# bounds the direct launcher process. Runtime varies with the platform.
LAUNCH_TIMEOUT = 300
# Per-connection output budgets in bytes, sized from the reference v00.09.02
# launch with generous headroom and each below MAX_OUTPUT, so every budget can
# fire while the total cap still holds. A child outgrowing its own budget
# refuses only its own connection; the total stream stays under MAX_OUTPUT as
# well.
CONNECTION_LIMITS = {
    "pinned_sources": 64 * 1024,
    "identity_stitch": 256 * 1024,
    "poa_stitch": 256 * 1024,
    "recomposition_stitch": 256 * 1024,
    "severance_stitch": 16 * 1024,
    "person_stitch": 128 * 1024,
    "common_control_stitch": 256 * 1024,
    "double_fibre_stitch": 896 * 1024,
    "ncnc_stitch": 256 * 1024,
    # The Delta E and Crown 2 sections are single JSON reports; real sizes are
    # NOT MEASURED here (their children read Git history this checkout lacks),
    # so these budgets are generous estimates, each still below MAX_OUTPUT.
    "deltae_stitch": 256 * 1024,
    "crown2_stitch": 896 * 1024,
}
JSON_HEADS = ("identity_stitch", "poa_stitch", "recomposition_stitch",
              "person_stitch", "common_control_stitch", "double_fibre_stitch")
JSON_REPORTS = ("deltae_stitch", "crown2_stitch")
# The launcher and every stitch child report refusals on stderr as
# "<NAME>: REFUSED <CODE>[: <DETAIL>]"; the code is the reason, the optional
# detail usually names the layer or file that refused.
NAMED_REFUSAL = re.compile(
    rb"(?P<subject>TECTONICA|PINNED_SOURCES|NCNC|[A-Z_]+_CONNECTION): REFUSED "
    rb"(?P<code>[A-Z0-9_]+)(?:: (?P<detail>[^\r\n]+))?\r?\n?")
# The pinned_sources child runs the XIV/XV stitch in-process; its model refusals
# keep the f58ba54 shapes: a named marker, or a structured mutation diagnostic.
XIV_DIAGNOSTIC = re.compile(
    rb"xiv_stitch: FAIL (?:(MISSING_REFUSAL): ([A-Z0-9_]+)|"
    rb"(WRONG_FIRST_MARKER): (wanted=[A-Z0-9_]+ got=[A-Z0-9_]+))\r?\n?")
XIV_NAMED = re.compile(rb"xiv_stitch: FAIL ([A-Z0-9_]+)\r?\n?")
# The Delta E and Crown 2 children report failures as "Delta E: <CODE>[: <detail>]"
# or "Crown 2: ..." on stderr with exit 2, without a "REFUSED" word.
LAUNCHER_ERROR = re.compile(
    rb"(?P<subject>Delta E|Crown 2): (?P<code>[A-Z0-9_]+)(?:: (?P<detail>[^\r\n]+))?\r?\n?")
SUBJECT_CANONICAL = {"Delta E": "deltae_stitch", "Crown 2": "crown2_stitch"}


class Refusal(ValueError):
    pass


def require(condition, code):
    if not condition:
        raise Refusal(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git(root, *args):
    try:
        result = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), *args],
            capture_output=True, text=True, encoding="utf-8", timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refusal("SOURCE_UNAVAILABLE") from exc
    require(result.returncode == 0, "SOURCE_GIT")
    return result.stdout.rstrip("\r\n")


def source_snapshot(root, expected_revision):
    """Check the quiescent root and all thirteen pinned layers; this is not a filesystem lock.

    Eleven layers are pinned by root gitlinks and checked out as their own
    repositories at the pinned commit; ProbeVI and Crown2 are ordinary tracked
    trees of the root commit and are checked through the root repository with a
    subtree scope, exactly as the launcher's own dependency check does.
    """
    root = Path(root).resolve()
    require(type(expected_revision) is str and
            re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", expected_revision), "REVISION_REQUIRED")
    pins = {}
    for name in SUBMODULE_LAYERS:
        row = git(root, "ls-tree", "HEAD", "--", "layers/" + name).split()
        require(len(row) == 4 and row[:2] == ["160000", "commit"]
                and row[3] == "layers/" + name, "LAYER_PIN_REQUIRED")
        pins[name] = row[2]
    for tracked in TRACKED_LAYERS:
        row = git(root, "ls-tree", "HEAD", "--", "layers/" + tracked).split()
        require(len(row) == 4 and row[:2] == ["040000", "tree"]
                and row[3] == "layers/" + tracked, "LAYER_PIN_REQUIRED")
        pins[tracked] = git(root, "rev-parse", "HEAD")
    revisions = {"spectrum": expected_revision}
    for name in LAYERS:
        revisions[name] = pins[name]
    for name, revision in revisions.items():
        if name == "spectrum" or name in TRACKED_LAYERS:
            folder = root
            scope = [] if name == "spectrum" else ["--", "layers/" + name]
        else:
            folder = root / "layers" / name
            scope = []
        require(Path(git(folder, "rev-parse", "--show-toplevel")).resolve() == folder,
                "SOURCE_ROOT")
        require(git(folder, "rev-parse", "HEAD") == revision, "SOURCE_REVISION")
        flags = git(folder, "ls-files", "-v", "-z", *scope).split("\0")
        require(not any(row[:1].islower() or row.startswith("S ") for row in flags if row),
                "SOURCE_HIDDEN_FLAGS")
        require(not git(folder, "status", "--porcelain=v1", "--untracked-files=all", "--ignored",
                        *scope), "SOURCE_DIRTY")
    files = {name: digest((root / path).read_bytes())
             for name, path in {**MODULES, **LAUNCHER_MODULES, **LAYER_MODULES}.items()}
    return {"revisions": revisions, "source_sha256": files}


def execute(root):
    """Start only the pinned root launcher, which runs its own children."""
    command = [sys.executable, "-B", str(root / "tectonica.py")]
    try:
        return subprocess.run(command, cwd=root, capture_output=True, timeout=LAUNCH_TIMEOUT,
                              env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    except (OSError, subprocess.TimeoutExpired):
        return subprocess.CompletedProcess(command, 2, b"", b"RUN_UNAVAILABLE")


def _object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "OUTPUT_DUPLICATE_KEY")
        result[key] = value
    return result


def decode(raw):
    def nonfinite(_):
        raise Refusal("OUTPUT_NUMBER")
    try:
        return json.loads(raw, object_pairs_hook=_object, parse_constant=nonfinite)
    except (ValueError, UnicodeError, RecursionError) as exc:
        if isinstance(exc, Refusal):
            raise
        raise Refusal("OUTPUT_JSON") from exc


def _interpret_pinned_sources(base, root, snapshot):
    """The launcher's first child: the supplied finite XIV/XV fixture contract."""
    require(len(base) == 48 and base[0].startswith("SOURCE_PROVENANCE "), "OUTPUT_SHAPE")
    provenance = decode(base[0][len("SOURCE_PROVENANCE "):])
    require(type(provenance) is dict and set(provenance) == set(MODULES), "SOURCE_PROVENANCE")
    for name, relative in MODULES.items():
        row = provenance[name]
        require(type(row) is dict and set(row) == {"path", "sha256"}
                and type(row["path"]) is str
                and Path(row["path"]).resolve() == (root / relative).resolve()
                and row["sha256"] == snapshot["source_sha256"][name], "SOURCE_PROVENANCE")
    cases = base[1:16]
    require(all(row.startswith("[PASS] ") for row in cases)
            and {row[len("[PASS] "):] for row in cases} == SCENARIOS
            and base[16] == "xiv_stitch selftest: 15/15 OK", "SCENARIO_SET")
    controls = base[17:45]
    require(all(row.startswith("[PASS] control ") for row in controls)
            and {row[len("[PASS] control "):] for row in controls} == CONTROL_IDS
            and base[45] == "xiv_stitch mutation/control rows: 28/28 OK", "CONTROL_SET")
    require(base[46].startswith("TRANSPORT ")
            and base[47] == "xiv_stitch: PASS (finite supplied witnesses only)", "OUTPUT_TAIL")
    transport = decode(base[46][len("TRANSPORT "):])
    require(type(transport) is dict and set(transport) ==
            {"pairing_verdict", "global_class_zero", "full_regime_w", "reason"}
            and transport["pairing_verdict"] == "ANNIHILATING"
            and transport["global_class_zero"] is False
            and transport["full_regime_w"] == "NOT_EVALUATED"
            and type(transport["reason"]) is str and bool(transport["reason"]), "TRANSPORT_SCOPE")
    return transport


def _decode_report(line):
    try:
        return decode(line if type(line) is bytes else line.encode("utf-8"))
    except Refusal as exc:
        raise Refusal("CONNECTION_RESULT") from exc


def _report_contract(name, report, snapshot):
    """The pinned output contract of the JSON-report children."""
    if name == "deltae_stitch":
        require(type(report) is dict and set(report) == DELTAE_KEYS
                and report["selected"] == "FAR", "CONNECTION_RESULT")
    else:
        require(type(report) is dict and report.get("schema") == CROWN2_SCHEMA
                and report.get("source_bindings") ==
                {name: revision for name, revision in snapshot["revisions"].items()
                 if name != "spectrum"}
                and bool(report.get("observer_reports")), "CONNECTION_RESULT")
    return report


def _interpret_connections(rest, snapshot):
    """The launcher's remaining children, each recorded under its own contract.

    Returns (finals, spans, reports, json_spans): the pinned final marker per
    child, each child's (begin, end) line span in ``rest`` coordinates, the
    decoded JSON reports, and each child's (json_begin, json_end) span."""
    require(rest, "OUTPUT_SHAPE")
    pos = 0
    finals = {}
    spans = {}
    reports = {}
    json_spans = {}
    for name, _layers in CONNECTIONS[1:]:
        begin = pos
        rows, teeth, marker = CONNECTION_CONTRACTS[name]
        if rows is not None:
            prefix, ids = rows
            block = [prefix + check_id for check_id in ids]
            require(rest[pos:pos + len(block)] == block, "CHECK_ROWS")
            pos += len(block)
        if teeth is not None:
            require(rest[pos] == teeth, "CHECK_ROWS")
            pos += 1
        if name in JSON_HEADS:
            require(rest[pos] == "{", "OUTPUT_SHAPE")
            json_start = pos
        if name in JSON_REPORTS:
            json_spans[name] = (pos, pos + 1)
            reports[name] = _report_contract(name, _decode_report(rest[pos]), snapshot)
            pos += 1
            finals[name] = "json-report"
            spans[name] = (begin, pos)
            continue
        found = [index for index, line in enumerate(rest) if line == marker]
        require(len(found) == 1 and found[0] >= pos, "CONNECTION_RESULT")
        if name == "severance_stitch":
            # The Severance child prints no report in --teeth mode: its teeth
            # line immediately follows its eleven check rows.
            require(found[0] == pos, "CONNECTION_RESULT")
        if name == "ncnc_stitch":
            # The NCNC child prints its compact JSON result on one line.
            require(found[0] > pos and rest[found[0] - 1].startswith("{"), "OUTPUT_SHAPE")
        pos = found[0] + 1
        finals[name] = marker
        spans[name] = (begin, pos)
        if name in JSON_HEADS:
            json_spans[name] = (json_start, found[0])
            reports[name] = _decode_report("\n".join(rest[json_start:found[0]]).encode("utf-8"))
        if name == "ncnc_stitch":
            json_spans[name] = (found[0] - 1, found[0])
            reports[name] = _decode_report(rest[found[0] - 1])
    require(pos == len(rest), "OUTPUT_TAIL")
    return finals, spans, reports, json_spans


def _walk_connections_lenient(rest, snapshot):
    """Walk connection sections without refusing: report the first incomplete
    connection as the refusing one. Returns (finals, spans, refusing)."""
    pos = 0
    finals, spans = {}, {}
    for name, _layers in CONNECTIONS[1:]:
        begin = pos
        rows, teeth, marker = CONNECTION_CONTRACTS[name]
        if rows is not None:
            prefix, ids = rows
            if rest[pos:pos + len(ids)] != [prefix + check_id for check_id in ids]:
                return finals, spans, name
            pos += len(ids)
        if teeth is not None:
            if pos >= len(rest) or rest[pos] != teeth:
                return finals, spans, name
            pos += 1
        if name in JSON_HEADS and (pos >= len(rest) or rest[pos] != "{"):
            return finals, spans, name
        found = None
        for index in range(pos, len(rest)):
            if rest[index] == marker:
                found = index
                break
        if found is None:
            return finals, spans, name
        if name == "ncnc_stitch" and found == pos:
            return finals, spans, name
        pos = found + 1
        finals[name] = marker
        spans[name] = (begin, pos)
    return finals, spans, None


def _line_starts(raw, lines):
    """Byte offset where each decoded line starts inside the raw stdout."""
    starts, pos = [], 0
    for line in lines:
        starts.append(pos)
        pos += len(line.encode("utf-8")) + 1
    starts.append(pos)
    return starts


def _section_measures(stdout, starts, spans):
    """Per-connection byte counts and digests over the exact stdout bytes.

    Returns (measures, over_budget): measures cover every section; over_budget
    is the first (connection, byte count) whose section exceeds its budget, or
    None. A caller turns that into a per-connection refusal, not an exception.
    """
    measures = {}
    over_budget = None
    for name, (begin, end) in spans.items():
        size = starts[end] - starts[begin]
        measures[name] = {"bytes": size, "sha256": digest(stdout[starts[begin]:starts[end]])}
        if size > CONNECTION_LIMITS[name] and over_budget is None:
            over_budget = (name, size)
    return measures, over_budget


# Children that report their own consumed source hashes, mapped from the
# report's key to the snapshot's source_sha256 key. Children not listed here
# report no source hashes (severance --teeth prints no report; the pinned
# sources child binds its six modules in the SOURCE_PROVENANCE line, already
# checked; Delta E and Crown 2 bind revisions, not hashes).
PROVENANCE_MAP = {
    "finite": "finite", "bc": "bc", "robust": "robust", "graph": "graph",
    "nest": "nest", "core": "core", "xiv_stitch": "xiv_stitch",
    "identity_transport": "identity_switch", "identity_replay": "identity_verify",
    "identity_certificate": "identity_certificate", "poa_audit": "poa_seam",
    "double_fibre_audit": "double_fibre_audit", "probe": "probe_vi", "poa": "poa_seam",
}
NCNC_NATIVE_KEYS = (("core", "ncnc_core"), ("access", "ncnc_access"),
                    ("control", "ncnc_control"), ("scenarios", "ncnc_scenarios"))


def _reported_source_failures(name, report, snapshot):
    """Suggestion 3: the child's own reported source digests must equal the
    digests this observation measured before the run. Returns the list of
    mismatching report keys (empty when the child reports nothing to check)."""
    measured = snapshot["source_sha256"]
    failures = []
    if name == "ncnc_stitch":
        sources = report.get("sources") if type(report) is dict else None
        native = sources.get("NCNC_SOURCE_SHA256") if type(sources) is dict else None
        for child, snap_key in NCNC_NATIVE_KEYS:
            if not type(native) is dict or native.get(child) != measured[snap_key]:
                failures.append("NCNC_SOURCE_SHA256." + child)
        if not type(sources) is dict or sources.get("PoA_SOURCE_SHA256") != measured["poa_seam"]:
            failures.append("PoA_SOURCE_SHA256")
        return failures
    if not type(report) is dict:
        return ["report"]
    if name == "person_stitch":
        if report.get("person_source_sha256") != measured["person_harness"]:
            failures.append("person_source_sha256")
    provenance = report.get("source_provenance")
    expected = REPORT_EXPECTED.get(name, ())
    for rep_key in expected:
        snap_key = PROVENANCE_MAP[rep_key]
        row = provenance.get(rep_key) if type(provenance) is dict else None
        if row is None:
            failures.append(rep_key + ":absent")
        elif not type(row) is dict or row.get("sha256") != measured[snap_key]:
            failures.append(rep_key)
    return failures


_IDENTITY_REPORTED = ("finite", "bc", "robust", "graph", "nest", "core", "xiv_stitch",
                      "identity_transport", "identity_replay", "identity_certificate")
_POA_REPORTED = _IDENTITY_REPORTED + ("poa_audit",)
_DF_REPORTED = _POA_REPORTED + ("double_fibre_audit",)
# Which source hashes each child must report (suggestion 3): every mapped key
# the child is expected to carry must be present and equal to the measured
# digest; children not listed report no source hashes (severance --teeth prints
# no report; pinned_sources binds its six modules in SOURCE_PROVENANCE, checked
# already; Delta E and Crown 2 bind revisions, not hashes).
REPORT_EXPECTED = {
    "identity_stitch": _IDENTITY_REPORTED,
    "poa_stitch": _POA_REPORTED,
    "recomposition_stitch": _POA_REPORTED,
    "person_stitch": _POA_REPORTED,
    "double_fibre_stitch": _DF_REPORTED,
    "common_control_stitch": ("probe", "poa"),
}
SOURCE_CHECKED_CONNECTIONS = tuple(REPORT_EXPECTED) + ("ncnc_stitch",)


def _connection_refused(measures, refusing, code, subject, detail=None):
    """A completed connection refused on evidence in its own output (byte
    budget or reported-source mismatch): earlier connections keep their
    VERIFIED result with measures, the refusing connection and its layers are
    REFUSED with the code, later ones NOT_MEASURED. Overall REFUSED."""
    layers, connections = _empty_unmeasured()
    seen = False
    for conn, owners in CONNECTIONS:
        if conn == refusing:
            seen = True
            entry = {"result": "REFUSED", "code": code, **measures.get(conn, {})}
            connections[conn] = entry
            for layer in owners:
                layers[layer] = {"stitch": conn, "result": "REFUSED", "code": code,
                                 **measures.get(conn, {})}
        elif not seen and conn in measures:
            connections[conn] = {"result": "VERIFIED", **measures[conn]}
            for layer in owners:
                layers[layer] = {"stitch": conn, "result": "VERIFIED", **measures[conn]}
    outcome = {"status": "REFUSED", "code": code, "subject": subject,
               "facts": {"layers": layers, "connections": connections}}
    if detail:
        outcome["diagnostic"] = detail
    return outcome


def _budget_refused(measures, over_budget):
    """A child over its byte budget refuses only itself (measured bytes and
    digest recorded on the refusal)."""
    name, size = over_budget
    measures = dict(measures)
    measures[name] = {"bytes": size, "sha256": measures[name]["sha256"]}
    return _connection_refused(measures, name, "CONNECTION_OUTPUT", name)
CONNECTION_ORDER_AFTER_PINNED = tuple(name for name, _ in CONNECTIONS[1:])


def interpret(result, root, snapshot):
    """Interpret the launcher output contract; each layer's result stays separate."""
    require(type(result.stdout) is bytes and type(result.stderr) is bytes
            and len(result.stdout) + len(result.stderr) <= MAX_OUTPUT, "OUTPUT_BYTES")
    if result.returncode != 0:
        return _interpret_failure(result, root, snapshot)
    require(not result.stderr, "OUTPUT_STDERR")
    try:
        lines = result.stdout.decode("utf-8").splitlines()
    except UnicodeError as exc:
        raise Refusal("OUTPUT_ENCODING") from exc
    require(len(lines) >= HEADER_LINES + 48, "OUTPUT_SHAPE")
    for index, name in enumerate(LAYERS):
        require(lines[index] == name + "_COMMIT " + snapshot["revisions"][name], "LAYER_COMMITS")
    transport = _interpret_pinned_sources(lines[PINNED_SPAN[0]:PINNED_SPAN[1]], root, snapshot)
    finals, rest_spans, reports, json_spans = _interpret_connections(lines[PINNED_SPAN[1]:], snapshot)
    spans = {"pinned_sources": PINNED_SPAN}
    spans.update({name: (begin + PINNED_SPAN[1], end + PINNED_SPAN[1])
                  for name, (begin, end) in rest_spans.items()})
    starts = _line_starts(result.stdout, lines)
    measures, over_budget = _section_measures(result.stdout, starts, spans)
    if over_budget is not None:
        return _budget_refused(measures, over_budget)
    for name in CONNECTION_ORDER_AFTER_PINNED:
        if name in reports and name in SOURCE_CHECKED_CONNECTIONS:
            failures = _reported_source_failures(name, reports[name], snapshot)
            if failures:
                return _connection_refused(measures, name, "SOURCE_MISMATCH", name,
                                           ", ".join(sorted(failures)))
    layers = {layer: {"stitch": LAYER_STITCH.get(layer), "result": "VERIFIED",
                      **(measures.get(LAYER_STITCH.get(layer)) or {})}
              for layer in LAYERS}
    require(tuple(layers) == LAYERS, "LAYER_COMMITS")
    facts = {"scenario_ids": sorted(SCENARIOS), "control_rows": 28, "transport": transport,
             "layers": layers,
             "connections": {name: {"marker": finals[name], **measures[name]}
                             for name in finals}}
    return {"status": "VERIFIED", "code": "SUPPLIED_FIXTURES", "facts": facts}


# The connection that reports each layer; the three Crown 2 source works are
# pinned and cleanliness-checked by the launcher itself and cited by Crown 2,
# but no launcher child runs them, so their stitch is None.
LAYER_STITCH = {layer: name for name, owners in CONNECTIONS for layer in owners}


def _empty_unmeasured():
    layers = {layer: {"stitch": LAYER_STITCH.get(layer), "result": "NOT_MEASURED"}
              for layer in LAYERS}
    connections = {name: {"result": "NOT_MEASURED"} for name, _ in CONNECTIONS}
    return layers, connections


def _detail_subject_layer(detail):
    """A refusal detail often names its layer: 'XIV' or 'Identity/harness/x'."""
    if not detail:
        return None
    first = detail.split("/")[0].strip()
    return first if first in LAYERS else None


CONNECTION_SUBJECT_LAYERS = {
    "PINNED_SOURCES": ("XIV", "XV"),
    "IDENTITY_CONNECTION": ("Identity",),
    "POA_CONNECTION": ("PoA",),
    "PERSON_CONNECTION": ("Person",),
    "COMMON_CONTROL_CONNECTION": ("ProbeVI",),
    "DOUBLE_FIBRE_CONNECTION": ("DoubleFibre",),
    "NCNC": ("NCNC",),
    "deltae_stitch": ("DeltaE",),
    "crown2_stitch": ("Crown2",),
}

# A refusing <NAME> also identifies its connection when it has one; TECTONICA
# names no single connection (its checks run before any child starts).
SUBJECT_CONNECTIONS = {
    "PINNED_SOURCES": "pinned_sources",
    "IDENTITY_CONNECTION": "identity_stitch",
    "POA_CONNECTION": "poa_stitch",
    "PERSON_CONNECTION": "person_stitch",
    "COMMON_CONTROL_CONNECTION": "common_control_stitch",
    "DOUBLE_FIBRE_CONNECTION": "double_fibre_stitch",
    "NCNC": "ncnc_stitch",
    "deltae_stitch": "deltae_stitch",
    "crown2_stitch": "crown2_stitch",
}


def _attributed_facts(result, root, snapshot, forced_refusing, code, subject_layers,
                      refused_connections=()):
    """Shared partial-run facts: completed connections VERIFIED (with their byte
    counts and digests), the refusing connection and the subject layers REFUSED
    with the code, everything else NOT_MEASURED. Refusal markings apply even
    when the stream is too short to attribute completions from."""
    layers, connections = _empty_unmeasured()
    completed = {}
    spans = {}
    refusing = forced_refusing
    try:
        lines = result.stdout.decode("utf-8").splitlines()
    except UnicodeError:
        lines = None
    if lines is not None and len(lines) >= 8:
        try:
            for index, name in enumerate(LAYERS):
                require(lines[index] == name + "_COMMIT " + snapshot["revisions"][name],
                        "LAYER_COMMITS")
            if len(lines) >= PINNED_SPAN[1]:
                try:
                    _interpret_pinned_sources(lines[PINNED_SPAN[0]:PINNED_SPAN[1]], root, snapshot)
                    completed["pinned_sources"] = "xiv_stitch: PASS (finite supplied witnesses only)"
                    spans["pinned_sources"] = PINNED_SPAN
                    finals, rest_spans, walk_refusing = _walk_connections_lenient(lines[PINNED_SPAN[1]:], snapshot)
                    completed.update(finals)
                    spans.update({name: (begin + PINNED_SPAN[1], end + PINNED_SPAN[1])
                                  for name, (begin, end) in rest_spans.items()})
                    if refusing is None:
                        refusing = walk_refusing
                except Refusal:
                    if refusing is None:
                        refusing = "pinned_sources"
            elif refusing is None:
                # Header only (or a truncated first child): the pinned_sources
                # connection is the one that did not complete.
                refusing = "pinned_sources"
        except Refusal:
            pass  # A broken header makes stream attribution unreliable.
    measures = {}
    if spans and lines is not None:
        starts = _line_starts(result.stdout, lines)
        for name, (begin, end) in spans.items():
            measures[name] = {"bytes": starts[end] - starts[begin],
                              "sha256": digest(result.stdout[starts[begin]:starts[end]])}
    over_budget = None
    for name in completed:
        if measures[name]["bytes"] > CONNECTION_LIMITS[name] and over_budget is None:
            over_budget = (name, measures[name]["bytes"])
    for name, owners in CONNECTIONS:
        if name in completed and (over_budget is None or name != over_budget[0]):
            connections[name] = {"result": "VERIFIED", **measures.get(name, {})}
            for layer in owners:
                layers[layer] = {"stitch": name, "result": "VERIFIED",
                                 **measures.get(name, {})}
        elif name in completed:
            connections[name] = {"result": "REFUSED", "code": "CONNECTION_OUTPUT",
                                 **measures[name]}
            for layer in owners:
                layers[layer] = {"stitch": name, "result": "REFUSED",
                                 "code": "CONNECTION_OUTPUT", **measures[name]}
    refused = set(subject_layers)
    if refusing is not None:
        refused.update(dict(CONNECTIONS)[refusing])
    for layer in refused:
        name = layers[layer]["stitch"]
        layers[layer] = {"stitch": name, "result": "REFUSED", "code": code}
    for name in refused_connections:
        if name in connections:
            connections[name] = {"result": "REFUSED", "code": code}
    return {"layers": layers, "connections": connections}


def _interpret_failure(result, root, snapshot):
    """Classify a non-zero launcher exit and attribute it per layer.

    Three shapes: an ``xiv_stitch: FAIL`` model refusal (exit 1) names the
    pinned_sources fixture; a ``<NAME>: REFUSED <code>[: <detail>]`` line names
    its connection and usually its layer; with empty stderr the failing
    connection is read from stdout (a failing check row, a severance ``FAIL``
    line, or NCNC's ``first_red=``). A crash (unclassified stderr, non-UTF-8
    stdout) stays NOT_MEASURED with empty facts.
    """
    stderr = result.stderr
    xiv = None
    if result.returncode == 1 and stderr:
        diagnostic = XIV_DIAGNOSTIC.fullmatch(stderr)
        named_fail = None if diagnostic else XIV_NAMED.fullmatch(stderr)
        if diagnostic:
            xiv = {"code": (diagnostic[1] or diagnostic[3]).decode("ascii"),
                   "diagnostic": (diagnostic[2] or diagnostic[4]).decode("ascii")}
        elif named_fail:
            xiv = {"code": named_fail[1].decode("ascii")}
    named = None if xiv else (NAMED_REFUSAL.fullmatch(stderr) if stderr else None)
    labelled = None
    if not xiv and not named and stderr:
        labelled = LAUNCHER_ERROR.fullmatch(stderr)
    if not xiv and not named and not labelled:
        if stderr:
            # Traceback or another unclassified failure: nothing is attributable.
            return {"status": "NOT_MEASURED", "code": "RUN_INCOMPLETE", "facts": {}}
        return _attribute_silent_failure(result, root, snapshot)
    code = xiv["code"] if xiv else named["code"].decode("ascii") if named else labelled["code"].decode("ascii")
    subject = ("xiv_stitch" if xiv else named["subject"].decode("ascii") if named
               else SUBJECT_CANONICAL[labelled["subject"].decode("ascii")])
    detail = (xiv.get("diagnostic") if xiv else
              named["detail"].decode("ascii") if named and named["detail"] else
              labelled["detail"].decode("ascii") if labelled and labelled["detail"] else None)
    outcome = {"status": "REFUSED", "code": code, "subject": subject, "facts": {}}
    if detail:
        outcome["diagnostic"] = detail
    subject_layers = list(CONNECTION_SUBJECT_LAYERS.get(subject, ()))
    detail_layer = _detail_subject_layer(detail)
    if detail_layer and detail_layer not in subject_layers:
        subject_layers.append(detail_layer)
    refusing = "pinned_sources" if xiv else None
    refused_connections = [name for name in (SUBJECT_CONNECTIONS.get(subject), refusing)
                           if name]
    outcome["facts"] = _attributed_facts(result, root, snapshot, refusing, code,
                                         subject_layers, refused_connections)
    return outcome


NCNC_CONTEXT = re.compile(r"NCNC CONTEXT: (\d+)/(\d+); first_red=(\S+)")


def _attribute_silent_failure(result, root, snapshot):
    """Non-zero exit with empty stderr: read the failing connection from stdout."""
    layers, connections = _empty_unmeasured()
    try:
        lines = result.stdout.decode("utf-8").splitlines()
    except UnicodeError:
        return {"status": "NOT_MEASURED", "code": "RUN_INCOMPLETE", "facts": {}}
    if len(lines) < HEADER_LINES:
        return {"status": "NOT_MEASURED", "code": "RUN_INCOMPLETE", "facts": {}}
    try:
        for index, name in enumerate(LAYERS):
            require(lines[index] == name + "_COMMIT " + snapshot["revisions"][name],
                    "LAYER_COMMITS")
    except Refusal:
        return {"status": "NOT_MEASURED", "code": "RUN_INCOMPLETE", "facts": {}}
    completed = {}
    spans = {}
    refusing = None
    fail_code = None
    if len(lines) >= PINNED_SPAN[1]:
        try:
            _interpret_pinned_sources(lines[PINNED_SPAN[0]:PINNED_SPAN[1]], root, snapshot)
            completed["pinned_sources"] = "xiv_stitch: PASS (finite supplied witnesses only)"
            spans["pinned_sources"] = PINNED_SPAN
        except Refusal:
            refusing = "pinned_sources"
    else:
        refusing = "pinned_sources"
    if refusing is None:
        rest = lines[PINNED_SPAN[1]:]
        pos = 0
        for name, _layers in CONNECTIONS[1:]:
            begin = pos
            rows, teeth, marker = CONNECTION_CONTRACTS[name]
            broke = False
            if rows is not None:
                prefix, ids = rows
                for check_id in ids:
                    if pos >= len(rest):
                        refusing, broke = name, True
                        break
                    line = rest[pos]
                    if line.startswith("FAIL ") or line.startswith("RED "):
                        fail_code = line.split()[1].split(":")[0]
                        refusing, broke = name, True
                        break
                    if line != prefix + check_id:
                        refusing, broke = name, True
                        break
                    pos += 1
            if broke:
                break
            if teeth is not None:
                if pos >= len(rest) or rest[pos] != teeth:
                    refusing = name
                    break
                pos += 1
            if name in JSON_HEADS and (pos >= len(rest) or rest[pos] != "{"):
                refusing = name
                break
            found = None
            if name == "ncnc_stitch":
                for index in range(pos, min(len(rest), pos + 12)):
                    match = NCNC_CONTEXT.fullmatch(rest[index])
                    if match:
                        found = index
                        if match[3] != "-":
                            fail_code = match[3]
                        break
                    if rest[index] == marker:
                        found = index
                        break
            else:
                for index in range(pos, len(rest)):
                    if rest[index] == marker:
                        found = index
                        break
            if found is None:
                refusing = name
                break
            if fail_code:
                refusing = name
                break
            pos = found + 1
            completed[name] = rest[found] if name == "ncnc_stitch" else marker
            spans[name] = (begin + PINNED_SPAN[1], pos + PINNED_SPAN[1])
    starts = _line_starts(result.stdout, lines)
    measures = {}
    for name, (begin, end) in spans.items():
        measures[name] = {"bytes": starts[end] - starts[begin],
                          "sha256": digest(result.stdout[starts[begin]:starts[end]])}
    over_budget = None
    for name in completed:
        if measures[name]["bytes"] > CONNECTION_LIMITS[name] and over_budget is None:
            over_budget = (name, measures[name]["bytes"])
    if over_budget is not None:
        return _budget_refused(measures, over_budget)
    outcome = {"status": "REFUSED" if fail_code else "NOT_MEASURED",
               "code": fail_code or "RUN_INCOMPLETE", "facts": {}}
    for name, owners in CONNECTIONS:
        if name in completed:
            connections[name] = {"result": "VERIFIED", **measures.get(name, {})}
            for layer in owners:
                layers[layer] = {"stitch": name, "result": "VERIFIED",
                                 **measures.get(name, {})}
        elif name == refusing and fail_code:
            connections[name] = {"result": "REFUSED", "code": fail_code}
            for layer in owners:
                layers[layer] = {"stitch": name, "result": "REFUSED", "code": fail_code}
    outcome["facts"] = {"layers": layers, "connections": connections}
    return outcome


class ObservationSession:
    """One trusted engine object, one local collection, one consumption.

    The private digest is provisioned by collect(), not read from the report.
    It protects this in-process exchange, not remote identity or durable replay.
    """
    def __init__(self, engine, connector_id, spectrum_root, expected_revision):
        self._engine = engine
        self._connector_id = connector_id
        self._root = Path(spectrum_root).resolve()
        self._revision = expected_revision
        self._registry = self._read_registry()
        self._source = source_snapshot(self._root, self._revision)
        self._nonce = secrets.token_hex(32)
        self._expected_digest = None
        self._collected = False
        self._consumed = False

    def _read_registry(self):
        return canonical_json(self._engine.registry_record(
            self._connector_id, actor_scope="nc25.architect"))

    def _unchanged(self):
        require(self._read_registry() == self._registry, "LEDGER_CONTEXT_CHANGED")
        require(source_snapshot(self._root, self._revision) == self._source, "SOURCE_CHANGED")

    def collect(self):
        require(not self._collected, "COLLECTION_ALREADY_ATTEMPTED")
        self._collected = True
        self._unchanged()
        started = datetime.now(timezone.utc).isoformat()
        result = execute(self._root)
        ended = datetime.now(timezone.utc).isoformat()
        self._unchanged()
        observation = interpret(result, self._root, self._source)
        report = {
            "format": "nc25ol-spectrum-observation/v1",
            "observation_id": self._nonce,
            "association": {"kind": "LOCAL_CONTEXT_ONLY",
                            "ledger_registry": json.loads(self._registry),
                            "measurement_to_declaration": "NOT_EVALUATED"},
            "measured_subject": MEASURED_SUBJECT,
            "source": self._source,
            "collection": {"started_at": started, "finished_at": ended,
                           "stdout_sha256": digest(result.stdout),
                           "stderr_sha256": digest(result.stderr),
                           "returncode": result.returncode},
            "observation": observation,
            "temporal": {"clock": "collector_wall_clock",
                         "semantic_validity": "NOT_ESTABLISHED",
                         "structural_time": "NOT_MEASURED",
                         "c1_c4_deployment": "NOT_EVALUATED"},
            "executable": False,
            "admission": "NOT_REQUESTED",
        }
        raw = canonical_json(report)
        self._expected_digest = digest(raw)
        return raw

    def receive(self, raw):
        require(self._expected_digest is not None, "LOCAL_COLLECTION_REQUIRED")
        require(not self._consumed, "OBSERVATION_REPLAY")
        require(type(raw) is bytes and 0 < len(raw) <= MAX_OUTPUT, "REPORT_BYTES")
        require(digest(raw) == self._expected_digest, "REPORT_CHANGED")
        self._unchanged()
        report = decode(raw)
        # Defense in depth behind the byte-digest check; not an independent
        # first-failure path for an externally substituted report.
        require(report["observation_id"] == self._nonce, "OBSERVATION_CONTEXT")
        require(report["executable"] is False and report["admission"] == "NOT_REQUESTED",
                "OBSERVATION_AUTHORITY")
        self._consumed = True
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spectrum-root", type=Path, required=True)
    parser.add_argument("--spectrum-revision", required=True,
                        help="Full commit selected independently by the operator")
    parser.add_argument("--output", type=Path, required=True, help="New file outside both source trees")
    args = parser.parse_args()
    output = args.output.resolve()
    require(not output.is_relative_to(ROOT) and
            not output.is_relative_to(args.spectrum_root.resolve()), "OUTPUT_OUTSIDE_SOURCES")
    # The example associates a real Spectrum run with an inactive synthetic Ledger.
    # No activation, grant, evaluation, permit, executor or network endpoint is used.
    from nc25_universal_ledger import UniversalConnectionLedger, FixedClock, bind_fixture
    fixture = json.loads((ROOT / "profiles/document-release/reference-connection.json").read_bytes())
    profile, declaration, _, _ = bind_fixture(
        *(fixture[k] for k in ("profile", "declaration", "grant", "intent")))
    engine = UniversalConnectionLedger(profile, declaration, secrets.token_bytes(32),
        clock=FixedClock(datetime(2026, 8, 1, 10, tzinfo=timezone.utc)), runtime_mode="demonstration")
    session = ObservationSession(engine, declaration["connector"]["connector_id"],
                                 args.spectrum_root, args.spectrum_revision)
    raw = session.collect()
    report = session.receive(raw)
    with output.open("xb") as stream:
        stream.write(raw)
    print(json.dumps({"report": str(output), "status": report["observation"]["status"],
                      "executable": report["executable"], "synthetic_ledger": True}))
    return 0 if report["observation"]["status"] == "VERIFIED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
