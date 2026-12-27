"""Hold the profile's read of one execution to its two outcomes, waiting and refusal.

An issued permit without a recorded execution keeps the branch waiting, and a repeated dispatch makes
no second transport call. A saved permit that the Ledger never issued is a refusal that reaches the
caller, and the branch stays open.
"""

import argparse
from contextlib import ExitStack, closing
import hashlib
from pathlib import Path
import secrets
import sqlite3
import tempfile

from lineage_profile import ASSIGN
from test_profile import A, ROOT, Lineage, Rejected, binding, bridge_for, local_witness, require


class FailingTransport:
    """The configured transport that fails its first call, after the permit is saved, and counts every call."""

    def __init__(self, inner):
        self.inner = inner
        self.calls = 0

    def send_data(self, *args, **kwargs):
        self.calls += 1
        if self.calls == 1:
            raise OSError("transport unavailable")
        return self.inner.send_data(*args, **kwargs)


def outcome_unknown(action):
    try:
        action()
    except Rejected as error:
        return str(error) == "DISPATCH_OUTCOME_UNKNOWN"
    return False


def scenario(deps, work, resources, mode):
    key_path = work / "trusted-site-key.bin"
    key_path.write_bytes(secrets.token_bytes(32))
    witness = local_witness(work, resources) if mode == "working" else None
    with Lineage(work / "lineage.sqlite") as app:
        bridge = bridge_for(deps, work / "native", app, key_path.read_bytes, witness, mode)
        root = app.root(ROOT, "complete root", b"root", ("A",), 1)
        a = app.delegate(root, ROOT, "A", A, "independent A", b"a")
        transport = bridge.transport = FailingTransport(bridge.transport)
        require(outcome_unknown(lambda: app.dispatch(a, ROOT, bridge.prover)), "FIRST_DISPATCH_UNCONFIRMED")
        branch = app.branch(a)
        attempt = branch["active_attempt"]
        require(attempt is not None and not attempt["confirmed"] and branch["waiting"], "ATTEMPT_RESERVED")
        reserved = binding(app, attempt["id"])

        # The permit is issued and saved, and no execution is recorded for it.
        try:
            waiting = bridge.reconcile(reserved)
        except Exception as error:
            raise AssertionError(f"EXECUTION_UNKNOWN_WAITS: {error!r}") from error
        require(waiting is None, "EXECUTION_UNKNOWN_WAITS")

        try:
            again = bridge.prove(reserved)
        except Exception as error:
            raise AssertionError(f"NO_SECOND_TRANSPORT_CALL: {error!r}") from error
        require(again is None and outcome_unknown(lambda: app.dispatch(a, ROOT, bridge.prover))
                and transport.calls == 1, f"NO_SECOND_TRANSPORT_CALL: {transport.calls} calls")

        # The attempt index keeps a permit this Ledger never issued.
        never_issued = hashlib.sha256(b"a permit this Ledger never issued").hexdigest()
        with closing(sqlite3.connect(bridge.index)) as db, db:
            db.execute("UPDATE phase SET permit = ? WHERE attempt = ? AND action = ?",
                       (never_issued, reserved["attempt_id"], ASSIGN))
        try:
            bridge.reconcile(reserved)
        except bridge.sdk.ContractViolation as error:
            require(type(error) is bridge.sdk.ContractViolation and error.code == "PERMIT_UNKNOWN",
                    f"PERMIT_UNKNOWN_REFUSED: {error!r}")
        else:
            raise AssertionError("PERMIT_UNKNOWN_REFUSED: the read returned instead of refusing")
        branch = app.branch(a)
        require(branch["waiting"] and not branch["active_attempt"]["confirmed"] and transport.calls == 1,
                "PERMIT_UNKNOWN_REFUSED: the branch did not stay open")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--demonstration", action="store_true")
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    mode = "demonstration" if args.demonstration else "working"
    with tempfile.TemporaryDirectory(prefix="native-read-", dir=args.work) as work, ExitStack() as resources:
        scenario(args.deps, Path(work), resources, mode)
    print("ok EXECUTION_UNKNOWN_WAITS")
    print("ok NO_SECOND_TRANSPORT_CALL")
    print("ok PERMIT_UNKNOWN_REFUSED")
    print("teeth: 3/3")


if __name__ == "__main__":
    main()
