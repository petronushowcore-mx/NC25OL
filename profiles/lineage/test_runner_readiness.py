"""Hold each check of the runner readiness adapter to a case that this check refuses.

Run it from this directory with `python -B test_runner_readiness.py`.
"""

import hashlib
import unittest

from lineage import Rejected, fingerprint
from runner_readiness import confirm_runner, readiness_request


NONCE = "0123456789abcdef" * 2
BINDING = {"root_id": "root", "step_id": "root", "grant_id": "grant-1", "attempt_id": "attempt-1", "actor": "worker",
           "activation": {"model": "alpha", "model_version": "1"}}


class RequestTests(unittest.TestCase):
    def test_a_nonce_is_32_to_64_lowercase_hexadecimal_digits(self):
        for nonce in ("a" * 32, "0" * 64):
            with self.subTest(nonce=nonce):
                self.assertTrue(readiness_request(BINDING, nonce).startswith(b"READY "))
        for nonce in ("a" * 31, "a" * 65, "A" * 32, "g" * 32, "a" * 32 + "\n", "", b"a" * 32, None, 7):
            with self.subTest(nonce=nonce), self.assertRaisesRegex(ValueError, "fresh cryptographically random"):
                readiness_request(BINDING, nonce)

    def test_a_request_belongs_to_one_binding_and_one_nonce(self):
        requests = {readiness_request(BINDING, NONCE), readiness_request(BINDING, "f" * 32),
                    readiness_request({**BINDING, "attempt_id": "attempt-2"}, NONCE)}
        self.assertEqual(len(requests), 3)
        self.assertEqual(len({request.splitlines()[0] for request in requests}), 3)


class ReceiptTests(unittest.TestCase):
    def receipt(self, digest, **changed):
        request = readiness_request(BINDING, NONCE)
        self.assertEqual(digest, hashlib.sha256(request).hexdigest())
        return {"call_id": "call-1", "input_sha256": digest, "echo": request.decode("ascii").splitlines()[0],
                "model": "alpha", "model_version": "1", **changed}

    def refused(self, observe, binding=BINDING):
        with self.assertRaises(Rejected) as raised:
            confirm_runner(binding, NONCE, observe)
        self.assertEqual(str(raised.exception), "RUNNER_RECEIPT_MISMATCH")

    def test_a_receipt_of_the_selected_runner_is_ready(self):
        proof = confirm_runner(BINDING, NONCE, self.receipt)
        digest = hashlib.sha256(readiness_request(BINDING, NONCE)).hexdigest()
        self.assertEqual({key: value for key, value in proof.items() if key != "id"},
                         {"status": "READY", "actor": "worker", "binding_sha256": fingerprint(BINDING),
                          "model": "alpha", "model_version": "1", "call_id": "call-1", "input_sha256": digest})
        another = confirm_runner(BINDING, NONCE, lambda digest: self.receipt(digest, call_id="call-2"))
        self.assertNotEqual(proof["id"], another["id"])

    def test_no_receipt_is_no_answer(self):
        self.assertIsNone(confirm_runner(BINDING, NONCE, lambda digest: None))

    def test_a_receipt_answers_this_request_for_the_selected_model(self):
        for changed in ({"call_id": None}, {"call_id": 7}, {"call_id": ""}, {"call_id": " \t"},
                        {"input_sha256": "0" * 64}, {"input_sha256": None}, {"echo": "READY"}, {"echo": None},
                        {"model": "beta"}, {"model": None}, {"model_version": "2"}, {"model_version": None}):
            with self.subTest(changed=changed):
                self.refused(lambda digest: self.receipt(digest, **changed))
        for name in ("call_id", "input_sha256", "echo", "model", "model_version"):
            with self.subTest(missing=name):
                self.refused(lambda digest: {key: value for key, value in self.receipt(digest).items() if key != name})

    def test_a_receipt_is_a_mapping(self):
        for receipt in ([], "READY", 0, True):
            with self.subTest(receipt=receipt):
                self.refused(lambda digest: receipt)

    def test_a_receipt_has_a_form_that_can_be_kept(self):
        for more in (object(), b"bytes", "\ud800", {2: "a", 10: "b"}, float("nan")):
            with self.subTest(more=repr(more)):
                self.refused(lambda digest: self.receipt(digest, more=more))

    def test_a_choice_without_a_model_and_its_version_confirms_no_runner(self):
        for model, version in ((None, None), ("alpha", None), (None, "1")):
            chosen = {"model": model, "model_version": version}
            binding = {**BINDING, "activation": chosen}
            request = readiness_request(binding, NONCE)
            receipt = {"call_id": "call-1", "input_sha256": hashlib.sha256(request).hexdigest(),
                       "echo": request.decode("ascii").splitlines()[0]}
            for named in (chosen, {name: value for name, value in chosen.items() if value is not None}):
                with self.subTest(chosen=chosen, named=named):
                    self.refused(lambda digest: {**receipt, **named}, binding)


if __name__ == "__main__":
    unittest.main()
