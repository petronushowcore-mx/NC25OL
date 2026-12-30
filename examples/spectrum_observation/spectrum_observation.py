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
# The layer files that the children start from, each with a digest of its own in
# the report. What those files load in turn, such as the other modules of Delta E
# and Crown 2, is held by the pinned revisions and the clean checkout alone. The
# ProbeVI certificate is pinned with its harness although the launcher does not
# read it: the owner's rule is that every harness file shipped with an executed
# companion is pinned.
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
# The trajectory observer, for a pinned commit that has it. The launcher's last child,
# the one of Crown 2, then prints the report of that observer after its own. The commit
# decides: the report is required from such a commit, and refused from any other as
# output that nobody announced. These are the files of the observer that lie outside its
# folder. The commit names the Python files below the folder, and each of them gets a
# digest under its path.
TRAJECTORY_MODULES = {
    "trajectory_stitch": "trajectory_stitch.py",
    "trajectory_mirrors_harness": "layers/Crown2-Mirrors/companion/harness.py",
    "trajectory_body_harness": "layers/Crown2-BodyIV/companion/harness.py",
    "witness_routes": "layers/WitnessRoutes/witness_routes_stitch.py",
    "crown2_witness_routes": "layers/WitnessRoutes/crown2_witness_routes.py",
}
TRAJECTORY_FOLDER = "layers/Trajectory"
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

# The contracts of the sections that are one JSON line each, which the last two
# children print. Their marker is None and the walker decodes the line.
DELTAE_KEYS = {"acting_mask", "selected"}
CROWN2_SCHEMA = "spectrum.crown2.v1"
TRAJECTORY_SCHEMA = "spectrum.trajectory.v1"
# The stages that are read here. A commit may have later ones behind them.
TRAJECTORY_STAGES = ["mary", "mirrors", "dynamics", "witness", "body"]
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
# asserted by _read_connection().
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
    "trajectory_stitch": (None, None, None),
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
# bounds the direct launcher process. Runtime varies with the platform, and a commit
# with the trajectory observer takes longer, more than six minutes on a crowded Linux runner.
LAUNCH_TIMEOUT = 900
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
    # The last three sections are single JSON reports. In real runs each had less
    # than ten kilobytes, so these budgets are generous, each still below MAX_OUTPUT.
    "deltae_stitch": 256 * 1024,
    "crown2_stitch": 896 * 1024,
    "trajectory_stitch": 64 * 1024,
}
JSON_HEADS = ("identity_stitch", "poa_stitch", "recomposition_stitch",
              "person_stitch", "common_control_stitch", "double_fibre_stitch")
JSON_REPORTS = ("deltae_stitch", "crown2_stitch", "trajectory_stitch")
# The launcher and most stitch children report refusals on stderr as
# "<NAME>: REFUSED <CODE>[: <DETAIL>]"; the code is the reason, the optional
# detail usually names the layer or file that refused.
NAMED_REFUSAL = re.compile(
    rb"(?P<subject>TECTONICA|PINNED_SOURCES|NCNC|[A-Z_]+_CONNECTION): REFUSED "
    rb"(?P<code>[A-Z0-9_]+)(?:: (?P<detail>[^\r\n]+))?\r?\n?")
# The pinned_sources child runs the XIV/XV stitch in-process; its model refusals
# keep the f58ba54 shapes: a named marker, or a structured mutation diagnostic.
XIV_REFUSAL = re.compile(
    rb"(?P<subject>xiv_stitch): FAIL (?P<code>[A-Z0-9_]+)(?:: (?P<detail>"
    rb"(?<=FAIL MISSING_REFUSAL: )[A-Z0-9_]+|"
    rb"(?<=FAIL WRONG_FIRST_MARKER: )wanted=[A-Z0-9_]+ got=[A-Z0-9_]+))?\r?\n?")
# The Delta E and Crown 2 children report failures as "Delta E: <CODE>[: <detail>]"
# or "Crown 2: ..." on stderr with exit 2, without a "REFUSED" word.
LAUNCHER_ERROR = re.compile(
    rb"(?P<subject>Delta E|Crown 2): (?P<code>[A-Z0-9_]+)(?:: (?P<detail>[^\r\n]+))?\r?\n?")
# The trajectory observer writes "TRAJECTORY REFUSED <CODE>[<separator><detail>]" with exit 2.
TRAJECTORY_ERROR = re.compile(
    rb"(?P<subject>TRAJECTORY) REFUSED (?P<code>[A-Z0-9_]+)(?::? (?P<detail>[^\r\n]+))?\r?\n?")
SUBJECT_CANONICAL = {"Delta E": "deltae_stitch", "Crown 2": "crown2_stitch", "TRAJECTORY": "trajectory_stitch"}
# With empty stderr a failing child names its reason on stdout, in place of a
# check row or, for NCNC, in its context line.
FAILED_ROW = re.compile(r"(?:FAIL|RED) ([^\s:]+)")
NCNC_CONTEXT = re.compile(r"NCNC CONTEXT: \d+/\d+; first_red=(\S+)")


class Refusal(ValueError):
    pass


def require(condition, code):
    if not condition:
        raise Refusal(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git(root, *args):
    try:
        # A listed name that is no UTF-8 is kept byte for byte.
        result = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), *args],
            capture_output=True, text=True, encoding="utf-8", errors="surrogateescape", timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refusal("SOURCE_UNAVAILABLE") from exc
    require(result.returncode == 0, "SOURCE_GIT")
    return result.stdout.rstrip("\r\n")


def connections(snapshot):
    """The sections that the launcher of the pinned commit prints, in order, with the layers that each reports."""
    return CONNECTIONS + ((("trajectory_stitch", ()),) if "trajectory_stitch" in snapshot["source_sha256"] else ())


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
    revisions = {"spectrum": expected_revision}
    for name in LAYERS:
        kind = "040000 tree" if name in TRACKED_LAYERS else "160000 commit"
        row = re.fullmatch(kind + r" (\S+)\tlayers/" + name, git(root, "ls-tree", "HEAD", "--", "layers/" + name))
        require(row, "LAYER_PIN_REQUIRED")
        revisions[name] = expected_revision if name in TRACKED_LAYERS else row[1]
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
    observer = {}
    # The checkout is clean, so the file is there exactly when the pinned commit has it.
    if (root / TRAJECTORY_MODULES["trajectory_stitch"]).is_file():
        below = git(root, "ls-files", "-z", "--", TRAJECTORY_FOLDER).split("\0")
        observer = {**TRAJECTORY_MODULES, **{path: path for path in below if path.endswith(".py")}}
    try:
        files = {name: digest((root / path).read_bytes())
                 for name, path in {**MODULES, **LAUNCHER_MODULES, **LAYER_MODULES, **observer}.items()}
    except OSError as exc:
        raise Refusal("SOURCE_MODULE") from exc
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
        value = json.loads(raw, object_pairs_hook=_object, parse_constant=nonfinite)
        json.dumps(value, ensure_ascii=False).encode("utf-8")  # An escaped half of a surrogate pair is no text.
        return value
    except Refusal:
        raise
    except (ValueError, RecursionError) as exc:
        raise Refusal("OUTPUT_JSON") from exc


def _interpret_pinned_sources(base, root, snapshot):
    """The launcher's first child: the supplied finite XIV/XV fixture contract."""
    require(len(base) == 48 and base[0].startswith("SOURCE_PROVENANCE "), "OUTPUT_SHAPE")
    provenance = decode(base[0][len("SOURCE_PROVENANCE "):])
    require(type(provenance) is dict and set(provenance) == set(MODULES), "SOURCE_PROVENANCE")
    for name, relative in MODULES.items():
        row = provenance[name]
        require(type(row) is dict and set(row) == {"path", "sha256"}
                and type(row["path"]) is str and "\0" not in row["path"]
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


def _decode_report(text):
    try:
        return decode(text)
    except Refusal as exc:
        raise Refusal("CONNECTION_RESULT") from exc


def _trajectory_contract(report, reading, snapshot):
    """The stages read the Crown 2 report that the same child printed before, and none of them says that it releases something.

    A stage behind the known ones has to be available as well. What else it says is kept and not judged."""
    stages = report["stages"]
    names, known, branches = list(stages), len(TRAJECTORY_STAGES), stages["witness"]["branches"]
    epoch = json.dumps([reading["snapshot"], reading["native_pulse"], reading["tick"]], separators=(",", ":"))
    return (report["schema"] == TRAJECTORY_SCHEMA
            and report["source_bindings"] == {name: snapshot["revisions"][name] for name in LAYERS}
            and report["mode"] == "retained" and names[:known] == TRAJECTORY_STAGES and report["through"] == names[-1]
            and stages["mary"]["snapshot"] == reading["snapshot"] and stages["mary"]["epoch"] == epoch
            and stages["mary"]["selector"] == "FAR" and stages["dynamics"]["all_viable"] is True
            and all(stages[name]["available"] is True for name in names[3:])
            and bool(branches) and all(type(branch) is dict for branch in branches) and "release" in stages["witness"]
            # The question goes to the class, so that a stage that is no object is refused as well.
            and all(dict.get(stages[name], "release", False) is False for name in names))


def _report_contract(name, report, snapshot, earlier):
    """The pinned output contract of a section that is one JSON report. ``earlier`` holds the reports of the sections above."""
    if name == "trajectory_stitch":
        try:
            require(_trajectory_contract(report, earlier["crown2_stitch"]["observer_reports"], snapshot), "CONNECTION_RESULT")
        except (KeyError, TypeError) as exc:  # a part is missing or is no object
            raise Refusal("CONNECTION_RESULT") from exc
    elif name == "deltae_stitch":
        require(type(report) is dict and set(report) == DELTAE_KEYS
                and report["selected"] == "FAR", "CONNECTION_RESULT")
    else:
        require(type(report) is dict and report.get("schema") == CROWN2_SCHEMA
                and report.get("source_bindings") ==
                {name: revision for name, revision in snapshot["revisions"].items()
                 if name != "spectrum"}
                and bool(report.get("observer_reports")), "CONNECTION_RESULT")


def _read_connection(name, rest, pos, snapshot, earlier):
    """Read one child's section, which starts at line ``pos`` of ``rest``, under
    its own contract. ``earlier`` holds the reports of the sections before it.
    Returns the line after it and its decoded JSON report, or None for the
    Severance child, which prints no report."""
    rows, teeth, marker = CONNECTION_CONTRACTS[name]
    if rows is not None:
        prefix, ids = rows
        block = [prefix + check_id for check_id in ids]
        require(rest[pos:pos + len(block)] == block, "CHECK_ROWS")
        pos += len(block)
    if teeth is not None:
        require(rest[pos:pos + 1] == [teeth], "CHECK_ROWS")
        pos += 1
    if name in JSON_REPORTS:
        require(len(rest) > pos, "OUTPUT_SHAPE")
        report = _decode_report(rest[pos])
        _report_contract(name, report, snapshot, earlier)
        return pos + 1, report
    if name in JSON_HEADS:
        require(rest[pos:pos + 1] == ["{"], "OUTPUT_SHAPE")
    found = [index for index, line in enumerate(rest) if line == marker]
    require(len(found) == 1, "CONNECTION_RESULT")
    end = found[0]
    if name == "severance_stitch":
        # The Severance child prints no report in --teeth mode: its teeth
        # line immediately follows its eleven check rows.
        require(end == pos, "CONNECTION_RESULT")
        return end + 1, None
    if name == "ncnc_stitch":
        # The NCNC child prints its compact JSON result on one line and nothing before it.
        require(end == pos + 1, "CONNECTION_RESULT")
        require(rest[end - 1].startswith("{"), "OUTPUT_SHAPE")
        return end + 1, _decode_report(rest[end - 1])
    return end + 1, _decode_report("\n".join(rest[pos:end]))


def _failure_code(name, section):
    """The reason a refusing child names on stdout, or None. ``section`` starts
    at the child's first line."""
    rows = CONNECTION_CONTRACTS[name][0]
    if rows is None:
        return None
    prefix, ids = rows
    for line, check_id in zip(section, ids):
        if line != prefix + check_id:
            match = FAILED_ROW.match(line)
            return match[1] if match else None
    for line in section[len(ids):] if name == "ncnc_stitch" else ():
        match = NCNC_CONTEXT.fullmatch(line)
        if match and match[1] != "-":
            return match[1]
    return None


def _header(snapshot):
    return [name + "_COMMIT " + snapshot["revisions"][name] for name in LAYERS]


def _lines(stdout):
    """The lines that the launcher printed. A JSON text may hold other separators, such as the one of a paragraph, and they end no line."""
    return [line.decode("utf-8") for line in stdout.splitlines()]


def _section_measures(stdout, spans):
    """Per-connection byte counts and digests over the exact stdout bytes,
    whatever line ending the platform of the launcher writes."""
    starts = [0]
    for line in stdout.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    return {name: {"bytes": starts[end] - starts[begin], "sha256": digest(stdout[starts[begin]:starts[end]])}
            for name, (begin, end) in spans.items()}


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
    """The child's own reported source digests must equal the digests this
    observation measured before the run. Returns the list of mismatching report
    keys (empty when the child reports nothing to check)."""
    measured = snapshot["source_sha256"]
    failures = []
    if name == "ncnc_stitch":
        sources = report.get("sources")
        sources = sources if type(sources) is dict else {}
        native = sources.get("NCNC_SOURCE_SHA256")
        for child, snap_key in NCNC_NATIVE_KEYS:
            if type(native) is not dict or native.get(child) != measured[snap_key]:
                failures.append("NCNC_SOURCE_SHA256." + child)
        if sources.get("PoA_SOURCE_SHA256") != measured["poa_seam"]:
            failures.append("PoA_SOURCE_SHA256")
        return failures
    if name == "person_stitch" and report.get("person_source_sha256") != measured["person_harness"]:
        failures.append("person_source_sha256")
    for rep_key in REPORT_EXPECTED.get(name, ()):
        provenance = report.get("source_provenance")
        row = provenance.get(rep_key) if type(provenance) is dict else None
        if row is None:
            failures.append(rep_key + ":absent")
        elif type(row) is not dict or row.get("sha256") != measured[PROVENANCE_MAP[rep_key]]:
            failures.append(rep_key)
    return failures


_IDENTITY_REPORTED = ("finite", "bc", "robust", "graph", "nest", "core", "xiv_stitch",
                      "identity_transport", "identity_replay", "identity_certificate")
_POA_REPORTED = _IDENTITY_REPORTED + ("poa_audit",)
_DF_REPORTED = _POA_REPORTED + ("double_fibre_audit",)
# Which source hashes each child must report: every mapped key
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


def _section_refusal(name, measure, report, snapshot):
    """Why a complete section is refused on evidence in its own output, as
    (code, detail), or None."""
    if measure["bytes"] > CONNECTION_LIMITS[name]:
        return "CONNECTION_OUTPUT", None
    failures = _reported_source_failures(name, report, snapshot)
    if failures:
        return "SOURCE_MISMATCH", ", ".join(sorted(failures))
    return None


# The connection that reports each layer; the three Crown 2 source works are
# pinned and cleanliness-checked by the launcher itself and cited by Crown 2,
# but no launcher child runs them, so their stitch is None.
LAYER_STITCH = {layer: name for name, owners in CONNECTIONS for layer in owners}


def _facts(results, snapshot):
    """Per-layer and per-connection facts of a launch that is not VERIFIED. A
    connection without a result, and each of its layers, is NOT_MEASURED."""
    unmeasured = {"result": "NOT_MEASURED"}
    return {"layers": {layer: {"stitch": LAYER_STITCH.get(layer),
                               **results.get(LAYER_STITCH.get(layer), unmeasured)} for layer in LAYERS},
            "connections": {name: dict(results.get(name, unmeasured)) for name, _ in connections(snapshot)}}


def _connection_refused(measures, reports, snapshot):
    """The outcome of a launch in which a complete connection is refused on
    evidence in its own output (byte budget or reported-source mismatch), or
    None. Earlier connections keep their VERIFIED result with measures, the
    refusing connection and its layers are REFUSED with the code, later ones
    NOT_MEASURED."""
    results = {}
    for name, measure in measures.items():
        refusal = _section_refusal(name, measure, reports.get(name), snapshot)
        if refusal:
            code, detail = refusal
            results[name] = {"result": "REFUSED", "code": code, **measure}
            outcome = {"status": "REFUSED", "code": code, "subject": name, "facts": _facts(results, snapshot)}
            if detail:
                outcome["diagnostic"] = detail
            return outcome
        results[name] = {"result": "VERIFIED", **measure}
    return None


def interpret(result, root, snapshot):
    """Interpret the launcher output contract; each layer's result stays separate."""
    require(type(result.stdout) is bytes and type(result.stderr) is bytes
            and len(result.stdout) + len(result.stderr) <= MAX_OUTPUT, "OUTPUT_BYTES")
    if result.returncode != 0:
        return _interpret_failure(result, root, snapshot)
    require(not result.stderr, "OUTPUT_STDERR")
    try:
        lines = _lines(result.stdout)
    except UnicodeError as exc:
        raise Refusal("OUTPUT_ENCODING") from exc
    require(len(lines) >= HEADER_LINES, "OUTPUT_SHAPE")
    require(lines[:HEADER_LINES] == _header(snapshot), "LAYER_COMMITS")
    transport = _interpret_pinned_sources(lines[PINNED_SPAN[0]:PINNED_SPAN[1]], root, snapshot)
    spans, reports, pos = {"pinned_sources": PINNED_SPAN}, {}, PINNED_SPAN[1]
    for name, _ in connections(snapshot)[1:]:
        end, reports[name] = _read_connection(name, lines, pos, snapshot, reports)
        spans[name], pos = (pos, end), end
    require(pos == len(lines), "OUTPUT_TAIL")
    measures = _section_measures(result.stdout, spans)
    refused = _connection_refused(measures, reports, snapshot)
    if refused:
        return refused
    layers = {layer: {"stitch": LAYER_STITCH.get(layer), "result": "VERIFIED",
                      **measures.get(LAYER_STITCH.get(layer), {})}
              for layer in LAYERS}
    facts = {"scenario_ids": sorted(SCENARIOS), "control_rows": 28, "transport": transport,
             "layers": layers,
             "connections": {name: {"marker": CONNECTION_CONTRACTS[name][2] or "json-report", **measures[name]}
                             for name, _ in connections(snapshot)[1:]}}
    if "trajectory_stitch" in reports:
        facts["trajectory"] = reports["trajectory_stitch"]  # whole, so that a later step can cite this report for what it takes
    return {"status": "VERIFIED", "code": "SUPPLIED_FIXTURES", "facts": facts}


def _completed_sections(stdout, root, snapshot):
    """Read how far a launch that failed got.

    Returns the measures and reports of the complete connections, the first
    connection that is not complete, or None, and the reason that connection
    names on stdout, or None. Returns None when nothing can be attributed,
    because the stream is no UTF-8 or its header does not name the pinned
    commits."""
    try:
        lines = _lines(stdout)
    except UnicodeError:
        return None
    if lines[:HEADER_LINES] != _header(snapshot):
        return None
    try:
        _interpret_pinned_sources(lines[PINNED_SPAN[0]:PINNED_SPAN[1]], root, snapshot)
    except Refusal:
        return {}, {}, "pinned_sources", None
    spans, reports, pos = {"pinned_sources": PINNED_SPAN}, {}, PINNED_SPAN[1]
    refusing = code = None
    for name, _ in connections(snapshot)[1:]:
        try:
            end, reports[name] = _read_connection(name, lines, pos, snapshot, reports)
        except Refusal:
            refusing, code = name, _failure_code(name, lines[pos:])
            break
        spans[name], pos = (pos, end), end
    return _section_measures(stdout, spans), reports, refusing, code


# A refusal's subject identifies its connection when it has one; TECTONICA
# names no single connection.
SUBJECT_CONNECTIONS = {
    "xiv_stitch": "pinned_sources",
    "PINNED_SOURCES": "pinned_sources",
    "IDENTITY_CONNECTION": "identity_stitch",
    "POA_CONNECTION": "poa_stitch",
    "RECOMPOSITION_CONNECTION": "recomposition_stitch",
    "SEVERANCE_CONNECTION": "severance_stitch",
    "PERSON_CONNECTION": "person_stitch",
    "COMMON_CONTROL_CONNECTION": "common_control_stitch",
    "DOUBLE_FIBRE_CONNECTION": "double_fibre_stitch",
    "NCNC": "ncnc_stitch",
    "deltae_stitch": "deltae_stitch",
    "crown2_stitch": "crown2_stitch",
    "trajectory_stitch": "trajectory_stitch",
}


def _interpret_failure(result, root, snapshot):
    """Classify a non-zero launcher exit and attribute it per layer.

    An ``xiv_stitch: FAIL`` model refusal (exit 1) names the pinned_sources
    fixture. A refusal in one of the forms of NAMED_REFUSAL, LAUNCHER_ERROR and
    TRAJECTORY_ERROR names its connection and usually its layer. With empty
    stderr the failing connection is read from stdout (a failing check row, a
    severance ``FAIL`` line, or NCNC's ``first_red=``). A crash (unclassified
    stderr, non-UTF-8 stdout) stays NOT_MEASURED with empty facts.
    """
    sections = _completed_sections(result.stdout, root, snapshot)
    if not result.stderr:
        return _attribute_silent_failure(sections, snapshot)
    patterns = [NAMED_REFUSAL, LAUNCHER_ERROR, TRAJECTORY_ERROR] + [XIV_REFUSAL] * (result.returncode == 1)
    match = next(filter(None, (pattern.fullmatch(result.stderr) for pattern in patterns)), None)
    if match is None:
        # Traceback or another unclassified failure: nothing is attributable.
        return {"status": "NOT_MEASURED", "code": "RUN_INCOMPLETE", "facts": {}}
    subject, code = match["subject"].decode("ascii"), match["code"].decode("ascii")
    subject = SUBJECT_CANONICAL.get(subject, subject)
    outcome = {"status": "REFUSED", "code": code, "subject": subject}
    detail_layer = None
    if match["detail"]:
        # A path in the detail need not be ASCII, nor valid UTF-8.
        outcome["diagnostic"] = match["detail"].decode("utf-8", errors="backslashreplace")
        # The detail often names its layer: 'XIV' or 'Identity/harness/x'.
        detail_layer = outcome["diagnostic"].split("/")[0]
    measures, reports, incomplete, _ = sections or ({}, {}, None, None)
    results = {}
    for name, measure in measures.items():
        refusal = _section_refusal(name, measure, reports.get(name), snapshot)
        results[name] = {**({"result": "REFUSED", "code": refusal[0]} if refusal else {"result": "VERIFIED"}),
                         **measure}
    # The refusal says which connection or layer it is about. Only when it names
    # neither is it attributed to the first connection that is not complete.
    refusing = SUBJECT_CONNECTIONS.get(subject)
    if refusing is None and detail_layer not in LAYERS:
        refusing = incomplete
    if refusing is not None:
        results[refusing] = {"result": "REFUSED", "code": code}
    outcome["facts"] = _facts(results, snapshot)
    if detail_layer in LAYERS:
        outcome["facts"]["layers"][detail_layer] = {"stitch": LAYER_STITCH.get(detail_layer),
                                                    "result": "REFUSED", "code": code}
    return outcome


def _attribute_silent_failure(sections, snapshot):
    """Non-zero exit with empty stderr: read the failing connection from stdout."""
    if sections is None:
        return {"status": "NOT_MEASURED", "code": "RUN_INCOMPLETE", "facts": {}}
    measures, reports, incomplete, code = sections
    refused = _connection_refused(measures, reports, snapshot)
    if refused:
        return refused
    results = {name: {"result": "VERIFIED", **measure} for name, measure in measures.items()}
    if code is not None:
        results[incomplete] = {"result": "REFUSED", "code": code}
    return {"status": "REFUSED" if code else "NOT_MEASURED", "code": code or "RUN_INCOMPLETE",
            "facts": _facts(results, snapshot)}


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
    require(not output.exists(), "OUTPUT_EXISTS")
    require(output.parent.is_dir(), "OUTPUT_PARENT")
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
