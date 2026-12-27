# Contributors

This file names the people whose questions, reviews, advice or independent work
changed what this package does or what it claims. It has two lists. The first
names intellectual contributions. The second names contributions of code.

An entry states the contribution it describes and nothing more. It does not make
the person an author of the implementation, and it is not an endorsement, a
validation or a certification of the package by that person or by any
organization named with them.

## Intellectual contributions

### Jozsef Fodor

Jozsef Fodor - Founder, NextOne | Independent Architectural Review & Runtime Governance

He identified the in-flight authority revocation gap between final upstream
validation and downstream consequence formation.

### Keith Crockett

He proposed the outgoing wire transfer reference test. Two otherwise identical
transactions are run, and in the second the authorization is withdrawn after
approval and before release, so the second must be held or refused. He set its
criteria, which are that the execution boundary detects the change in authority
on its own, that the evidence of authorization state, policy, decision and
actual execution or refusal does not depend on a model's interpretation, and
that the exact point of irrevocability is defined, so that preventing an
execution is not confused with reversing a completed payment.

### Robert Bell

He advised on banking risk.

### Chris Perkins

He is the author of [OTCS](https://github.com/open-trust-commons/otcs-registry),
the separate registry project that the package's OTCS bridge and profile connect
the Ledger to. The project strengthens the construction as a whole.

## Code contributions

This list has no entries yet. The implementation in this package is by Maksim
Barziankou (MxBv).
