# Mutation testing: method, results, and the one surviving mutant

A mutation check breaks one condition of the code under test and runs the test file that is *supposed* to notice. A surviving mutant is a
question about the tests, not something to hide. No assertion was edited merely to raise the score: every kill below came from a test
that describes real behaviour, and two of the early survivors exposed genuine missing tests which were then added.

Helper: `mutate.sh <file> <old> <new> <tests>` copies the project, applies one textual replacement and runs the named tests.

| Area | Mutants | Killed | Notes |
| --- | --- | --- | --- |
| Phase 2 ownership/protocol rules (PKG-001/004/006) | 5 | 5 | three first survived; isolating tests added |
| Phase 3 build/strategy/targets/versions/states/graph/source/archive | 11 | 10 | one survivor, below |
| Phase 2/3 validators (PKG-002/003/005/007, ABI, SCH, MIG, PKG-009/010) | 13 | 13 | one first survived (`.changes` Binary list): test added |
| Real-defect regressions (below) | 8 | 8 | each regression test fails when its defect is reintroduced |

## The one surviving mutant

`source.safe_extract`: `tf.extractall(dest, filter="data")` → `tf.extractall(dest)`.

* **On Python 3.14 (this machine) it is equivalent.** 3.14 made `data` the default extraction filter, so removing the explicit argument
  changes nothing and no test can tell them apart.
* **It is not harmless on older interpreters, which `requires-python >= 3.11` permits.** Measured directly with a hostile archive
  (`top/../../escaped.txt`):

  | interpreter | no filter (the mutant) | `filter="data"` (as shipped) |
  | --- | --- | --- |
  | Python 3.13 | **extracted; the file escaped the destination** | refused (`OutsideDestinationError`) |
  | Python 3.14 | refused | refused |

  So the explicit argument is a real security control that the tests cannot demonstrate *on 3.14*. It is kept deliberately.
* **Why the tests are not rewritten to "kill" it:** asserting that the source text contains `filter="data"` would be testing the
  implementation, not behaviour. The behavioural tests (`test_hostile_archives_are_refused`: `..`, absolute path, symlink escape,
  two top-level directories) do kill the mutant on any interpreter whose default is not `data`; the `validate.yml` workflow runs the
  suite on `ubuntu-24.04` (Python 3.12), where they fail against the mutant. The residual risk is local-only (running the suite on
  3.14 and shipping to 3.12), which is why the pin stays.

## Mutants that survived at first and what they taught

| Survivor | Cause | Resolution |
| --- | --- | --- |
| three PKG-004 sub-conditions | each masked by another failing condition in the same fixture | isolating tests (arch-any owner only; header-carrying owner only; component split across packages only) |
| `.changes` `Binary:` list vs actual `.deb`s | no test | test added; mutant killed |
| predicted path ending in `.gz` | no test (only the payload side was covered) | test for upstream-precompressed files added; mutant killed |
| first attempt at "defect 1" | I mutated the wrong line (predicted side) | re-run against the payload-side normalization: killed |

Limits of this exercise: mutants were hand-picked at decision points, not generated exhaustively; the real-build suites are not
re-run per mutant (too slow), so real-build behaviour is protected by the opt-in suites instead.
