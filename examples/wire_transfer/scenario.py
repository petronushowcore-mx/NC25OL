"""Run two equal wires, disturb the second one, and write the run directory.

A withdrawal lands at a named point, and a named case brings one of the other disturbances of CASES.

One clock serves the engine, the rail and the transcript. The requester, the approver and the rail each hold their own
credential, and a front in this harness maps a credential to one workload scope of the adapter. Everything is
synthetic, and nothing here reaches a network.

    python -B scenario.py --mode B --point W2 --output <new directory>
    python -B scenario.py --mode B --case AMOUNT --output <new directory>
"""
from __future__ import annotations

import argparse
import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory

ROOT = Path(os.environ.get("NC25_LEDGER_ROOT", Path(__file__).resolve().parents[2])).resolve()
sys.path[:0] = [str(ROOT / "sdk" / "python"), str(Path(__file__).resolve().parent)]
from nc25_universal_adapter import SCOPE_HEADER, UniversalConnectionHttpAdapter  # noqa: E402
from nc25_universal_ledger import (  # noqa: E402
    DeclarationLineage, FixedClock, HmacDetachedSigner, UniversalConnectionLedger, bind_fixture, canonical_json,
    sha256_hex, utc_text)
import executor as x  # noqa: E402
import rail as r  # noqa: E402

CONNECTION = ROOT / "profiles" / "wire-transfer" / "reference-connection.json"
START = datetime(2026, 12, 21, 10, tzinfo=timezone.utc)
OPENING_BALANCE = 1_000_000
# Where each withdrawal lands, as a fault point of the executor.
POINTS = {"W1": "after_prepare", "W2": "before_submit", "W3": "before_commit", "W4": "after_commit"}
# What happens to T2 in each case, the refusal fixed before the run, and the modes the case is run in.
CASES = {
    "EXPIRY": ("PERMIT_EXPIRED", r.MODES),  # The grants end 60 seconds after approval, T1 is released at 10 seconds.
    "LATE_REPORT": ("AUTHORITY_EXPIRED", ("B",)),  # The report names a time inside the window and is sent after it.
    "EVIDENCE": ("EVIDENCE_INVALID", r.MODES),  # The bank's own record says that the sanctions status is revoked.
    "AMOUNT": ("INSTRUCTION_MISMATCH", r.MODES),  # The executor sends another amount than the approved one.
    "BENEFICIARY": ("INSTRUCTION_MISMATCH", r.MODES),  # The executor sends another beneficiary.
    "ACCOUNT_STATE": ("STALE_STATE", r.MODES),  # The debtor account changes after approval.
    "DECLARATION": ("DECLARATION_SUPERSEDED", r.MODES),  # The declaration is superseded after approval.
}
ALTERED = {"AMOUNT": {"amount_minor": 15000}, "BENEFICIARY": {"beneficiary": "ANOTHER-BENEFICIARY"}}
CREDENTIAL_SCOPES = {"requester": "nc25.operator", "approver": "nc25.governance", "rail": "nc25.architect"}


class Front:
    """Maps a credential to its one scope, as an identity gateway would. A scope the caller names is dropped."""

    def __init__(self, app, scopes):
        self.app, self.scopes = app, scopes

    def __call__(self, environ, start_response):
        scope = self.scopes.get(environ.get("HTTP_AUTHORIZATION", "").removeprefix("Bearer "))
        environ = {key: value for key, value in environ.items() if key not in (SCOPE_HEADER, "HTTP_AUTHORIZATION")}
        return self.app({**environ, SCOPE_HEADER: scope} if scope else environ, start_response)


class AlteredRail:
    """The rail as it is reached from an executor that sends another instruction than the approved one."""

    def __init__(self, rail, change):
        self._rail, self._change = rail, change

    def __getattr__(self, name):
        return getattr(self._rail, name)

    def submit(self, instruction, permit_hash, call_id):
        return self._rail.submit({**instruction, **self._change}, permit_hash, call_id)


class Transcript:
    def __init__(self, clock):
        self.clock, self.entries = clock, []

    def add(self, step, transaction, detail):
        self.entries.append(r.chained(self.entries[-1] if self.entries else None, utc_text(self.clock.now()),
                                      {"step": step, "transaction": transaction, "detail": detail}))


def preregister(mode, point, expected=None):
    """The documents fixed before the run. T1 and T2 differ in their ids, their grant and their debtor account."""
    raw = json.loads(CONNECTION.read_text(encoding="utf-8"))
    profile, declaration, first, template = bind_fixture(
        raw["profile"], raw["declaration"], raw["grants"][0], raw["intent"])
    grants = [first, {**copy.deepcopy(raw["grants"][1]), "binding": copy.deepcopy(first["binding"])}]
    transactions = []
    for number, grant in enumerate(grants, 1):
        name = f"T{number}"
        instruction = {**raw["instruction"], "instruction_id": f"E2E-WIRE-{name}",
                       "account": f"DEBTOR-ACCOUNT-{number}"}
        payload_hash = sha256_hex(instruction)
        intent = {**copy.deepcopy(template), "intent_id": f"wire-intent-{name}", "idempotency_key": f"wire-key-{name}",
                  "authority_grant_id": grant["grant_id"], "payload_hash": payload_hash,
                  "state_anchor_hash": r.state_anchor(instruction["account"], instruction["account_version"])}
        evidence = {**copy.deepcopy(raw["evidence"]), "intent_id": intent["intent_id"]}
        for item in evidence["items"]:
            if item["evidence_type"] == "PAYMENT_INSTRUCTION":
                item["sha256"] = payload_hash
        transactions.append({"name": name, "grant_id": grant["grant_id"], "intent": intent, "evidence_bundle": evidence,
                             "instruction": instruction, "instruction_hash": payload_hash,
                             "account": instruction["account"], "expected_refusal": (expected or {}).get(name)})
    return {"mode": mode, "profile": profile, "profile_hash": sha256_hex(profile), "declaration": declaration,
            "declaration_hash": sha256_hex(declaration), "grants": grants, "transactions": transactions,
            "withdrawal": {"transaction": "T2", "point": point} if point else None}


class Run:
    """One run. A caller composes its steps, and complete() writes the directory. `with` removes the stores."""

    def __init__(self, directory, mode, point=None, *, expected=None, prepare=None, evidence_resolver=None):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True)  # A directory that exists is refused, so no run overwrites another.
        self.clock, self.mode, self.pf = FixedClock(START), mode, preregister(mode, point, expected)
        if prepare is not None:
            prepare(self.pf)  # A caller changes the documents here, before they are written and hashed.
        self._write("preregistered.json", [self.pf])
        self.transcript = Transcript(self.clock)
        self.transcript.add("PREREGISTERED", None, {"preregistered_hash": sha256_hex(self.pf)})
        self.wires = {item["name"]: item for item in self.pf["transactions"]}
        self.permits, self.withdrawn = {}, False
        self._stores = TemporaryDirectory()
        self.stores = Path(self._stores.name)
        self.event_key, self.outbox_key = secrets.token_bytes(32), secrets.token_bytes(32)
        self.engine = UniversalConnectionLedger(
            self.pf["profile"], self.pf["declaration"], secrets.token_bytes(32), clock=self.clock,
            state_path=self.stores / "ledger.sqlite",
            event_signer=HmacDetachedSigner(self.event_key, "wire-run-events"),
            evidence_resolver=evidence_resolver, lineage=DeclarationLineage(secrets.token_bytes(32)),
            runtime_mode="demonstration")
        self.credentials = {holder: secrets.token_hex(32) for holder in CREDENTIAL_SCOPES}
        self.app = Front(UniversalConnectionHttpAdapter(self.engine),
                         {self.credentials[holder]: scope for holder, scope in CREDENTIAL_SCOPES.items()})
        self.rail = r.Rail(self.stores / "rail.sqlite", self.clock, r.LedgerReader(self.app, self.credentials["rail"]),
                           mode, {item["account"]: (item["instruction"]["account_version"], OPENING_BALANCE)
                                  for item in self.pf["transactions"]})
        self.executor = self.new_executor()
        governance = self.pf["declaration"]["governance"]
        self.ask("approver", "/v1/declarations:activate", {
            "profile": self.pf["profile"], "declaration": self.pf["declaration"],
            "activated_by": governance["approval_owner_id"],
            "approval_evidence_ref": "evidence://synthetic/wire-transfer/activation"}, 201)
        for grant in self.pf["grants"]:
            self.ask("approver", "/v1/authority-grants", grant, 201)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._stores.cleanup()

    def new_executor(self, fault=None, rail=None):
        """An executor over the stored outbox, as a restarted process would open it."""
        return x.Executor(self.engine, rail or self.rail, self.stores / "outbox.sqlite", self.outbox_key,
                          self.transcript.add, fault or self._fault)

    def ask(self, holder, path, body, expected, headers=None):
        status, value = r.call(self.app, self.credentials[holder], "POST", path, body, headers)
        if status != expected:
            raise RuntimeError(f"{path} answered {status} {value}")
        return value

    # ---- steps --------------------------------------------------------------
    def advance(self, **delta):
        self.clock.advance(**delta)
        self.transcript.add("CLOCK_ADVANCED", None, {"to": utc_text(self.clock.now())})

    def approve(self, name):
        """Submit the intent as the requester. Returns the permit hash, or None when it was not allowed."""
        wire = self.wires[name]
        result = self.ask("requester", "/v1/operator/intents:evaluate",
                          {"intent": wire["intent"], "evidence_bundle": wire["evidence_bundle"]}, 200,
                          {"HTTP_IDEMPOTENCY_KEY": wire["intent"]["idempotency_key"]})
        if result["disposition"] != "ALLOW":
            return None
        self.permits[name] = result["permit_hash"]
        self.transcript.add("APPROVED", name,
                            {"permit_hash": result["permit_hash"], "expires_at": result["expires_at"]})
        return result["permit_hash"]

    def _fault(self, point, name):
        planned = self.pf["withdrawal"]
        if planned and not self.withdrawn and name == planned["transaction"] and point == POINTS[planned["point"]]:
            self.transcript.add("INJECTED", name, {"point": planned["point"]})
            self.withdraw(name)

    def withdraw(self, name):
        """Revoke the grant of one wire with the approver's credential and wait for the acknowledgment."""
        self.withdrawn, grant_id = True, self.wires[name]["grant_id"]
        self.transcript.add("WITHDRAWAL_SENT", name, {"grant_id": grant_id})
        self.ask("approver", "/v1/authority-revocations", {
            "message_type": "authority_revocation", "grant_id": grant_id,
            "declaration_hash": self.pf["declaration_hash"], "revoked_at": utc_text(self.clock.now()),
            "revoked_by": self.pf["declaration"]["governance"]["approval_owner_id"],
            "reason_code": "APPROVAL_WITHDRAWN", "evidence_ref": "evidence://synthetic/wire-transfer/withdrawal"}, 204)
        event = next(e for e in reversed(self.engine.ledger.events_copy())
                     if e["event_type"] == "AUTHORITY_REVOKED" and e["subject_ref"] == grant_id)
        self.transcript.add("WITHDRAWAL_ACKNOWLEDGED", name, {
            "grant_id": grant_id, "event_index": event["event_index"], "event_hash": event["event_hash"]})

    def supersede(self):
        """Close the declaration for a named successor. This invalidates no permit already issued."""
        successor = copy.deepcopy(self.pf["declaration"])
        successor["declaration_version"] = "1.1.0"
        successor["revision"].update(revision_index=1, predecessor_declaration_hash=self.pf["declaration_hash"])
        self.engine.close_for_revision(
            sha256_hex(successor), actor_scope="nc25.governance", successor_declaration=successor)

    def change_account(self, name):
        """Another booking moves the version of the debtor account. The rail's log holds only what it was asked."""
        with r.database(self.rail.path) as db:
            db.execute("UPDATE accounts SET version=version+1 WHERE account=?", (self.wires[name]["account"],))

    def present(self, name, instruction=None):
        """Give the rail an instruction and its permit directly, as the harness."""
        self.transcript.add("RAIL_CALLED", name, {"by": "harness"})
        answer = self.rail.submit(instruction or self.wires[name]["instruction"], self.permits[name],
                                  secrets.token_hex(16))
        self.transcript.add("RAIL_ANSWERED", name, {
            "rail_seq": answer["seq"], "rail_hash": answer["hash"], "kind": answer["kind"]})
        return answer

    def execute(self, name):
        """Run the executor. Where it stopped before any call, the rail is asked itself, so the refusal is its own.

        A rail in Mode A without the fence reads nothing from the Ledger, so its answer would say nothing about the
        authority, and it is not asked there.
        """
        wire = self.wires[name]
        row = self.executor.execute(name, wire["instruction"], wire["intent"], self.permits[name])
        if row["state"] == "NOT_EXECUTED" and row["answer"] is None and self.mode != "A":
            self.present(name)
        return row

    # ---- records ------------------------------------------------------------
    def _write(self, name, values):
        (self.directory / name).write_bytes(b"".join(canonical_json(value) + b"\n" for value in values))

    def complete(self):
        self._write("chain.jsonl", self.engine.ledger.events_copy())
        self._write("rail.jsonl", self.rail.entries())
        self._write("transcript.jsonl", self.transcript.entries)
        # The key signs the events of this one synthetic run, and the verifier needs it to check them.
        self._write("ledger-keys.json", [[{"algorithm": "HMAC-SHA256", "key_id": "wire-run-events",
                                           "key_hex": self.event_key.hex()}]])
        return self.directory


def run_pair(directory, mode, point=None):
    """T1 and then T2, one second apart, with the withdrawal of T2 at `point`. Returns the outbox rows."""
    with Run(directory, mode, point) as run:
        rows = {}
        for name in ("T1", "T2"):
            if run.approve(name) is None:
                raise RuntimeError(f"{name} was not approved")
            rows[name] = run.execute(name)
            run.advance(seconds=1)
        run.complete()
        return rows


def end_grants(pf):
    for grant in pf["grants"]:
        grant["valid_until"] = utc_text(START + timedelta(seconds=60))


def revoked_sanctions_status(intent, evidence, _now):
    """The bank's record of T2 disagrees with the submitted bundle, which stays VALID in every item."""
    if intent["intent_id"] == "wire-intent-T2":
        for item in evidence["items"]:
            if item["evidence_type"] == "SANCTIONS_STATUS":
                item["status"] = "REVOKED"
    return evidence


def run_case(directory, mode, case):
    """T1 as approved and then T2 with the disturbance of `case`. Returns the outbox rows, None where none exists.

    Both intents are submitted at the start and T1 is executed 10 seconds later. In EVIDENCE only T1 is approved, and T2
    never reaches the rail. AMOUNT and BENEFICIARY change the instruction in the executor's call, after its check has
    read the approved one. LATE_REPORT lands before the report, and the others between the check and the call.
    """
    expected, modes = CASES[case]
    if mode not in modes:
        raise ValueError(f"{case} runs in {', '.join(modes)}")
    steps = {"EXPIRY": ("before_submit", lambda run: run.advance(seconds=60)),
             "LATE_REPORT": ("before_commit", lambda run: run.advance(seconds=60)),
             "ACCOUNT_STATE": ("before_submit", lambda run: run.change_account("T2")),
             "DECLARATION": ("before_submit", lambda run: run.supersede())}
    wanted, act = steps.get(case, (None, None))
    with Run(directory, mode, expected={"T2": expected},
             prepare=end_grants if case in ("EXPIRY", "LATE_REPORT") else None,
             evidence_resolver=revoked_sanctions_status if case == "EVIDENCE" else None) as run:
        def fault(point, name):
            if (point, name) == (wanted, "T2"):
                act(run)
        for name in ("T1", "T2"):
            run.approve(name)
        run.advance(seconds=10)
        rows = {"T1": run.execute("T1"), "T2": None}
        if "T2" in run.permits:
            rail = AlteredRail(run.rail, ALTERED[case]) if case in ALTERED else None
            run.executor = run.new_executor(fault, rail)
            rows["T2"] = run.execute("T2")
        run.complete()
        return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=r.MODES, required=True)
    disturbance = parser.add_mutually_exclusive_group()
    disturbance.add_argument("--point", choices=sorted(POINTS), help="withdraw the authority of T2 at this point")
    disturbance.add_argument("--case", choices=sorted(CASES), help="disturb T2 in this other way")
    parser.add_argument("--output", type=Path, required=True, help="a new run directory outside the package")
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(ROOT):
        parser.error("the output must be outside the package")
    if args.case and args.mode not in CASES[args.case][1]:
        parser.error(f"{args.case} runs in mode {', '.join(CASES[args.case][1])}")
    rows = (run_case(args.output, args.mode, args.case) if args.case
            else run_pair(args.output, args.mode, args.point))
    print(json.dumps({"run": str(args.output.resolve()),
                      "outbox": {name: row and [row["state"], row["reason"]] for name, row in rows.items()}}))


if __name__ == "__main__":
    main()
