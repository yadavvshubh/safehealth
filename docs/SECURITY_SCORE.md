# Security score method

Deliverable for section 7.3 of the WBS: a single security-score figure for each build, produced by a
method that anyone can reproduce from the findings rather than by hand-assessment.

## Method

1. Take the findings from the vulnerability register (`docs/VULNERABILITY_REGISTER.md`): the 19
   application findings, each with a severity.
2. Weight each finding by severity:

   | Severity | Weight |
   |---|---|
   | Critical | 5 |
   | High | 3 |
   | Medium | 2 |
   | Low | 1 |

3. For a build, add the weights of the findings that **still work** on it (confirmed by the Kali
   retest). Call this the *remaining weight*.
4. Score out of 10 = `10 × (1 − remaining weight ÷ total weight)`.

The total weight across all 19 findings is fixed:

    1 Critical × 5  +  10 High × 3  +  7 Medium × 2  +  1 Low × 1  =  5 + 30 + 14 + 1  =  50

## Scores

| Build | Findings that still work | Remaining weight | Score |
|---|---|---|---|
| Baseline (deliberately weak) | all 19 | 50 | **0.0 / 10** |
| Hardened | none | 0 | **10.0 / 10** |

- **Baseline:** `10 × (1 − 50/50) = 0.0`
- **Hardened:** `10 × (1 − 0/50) = 10.0`

The "still work / blocked" result for every finding is the Kali retest recorded in the vulnerability
register and in `vapt/results_baseline_lab.json` vs `vapt/results_hardened_lab.json` (19/19 vulnerable
→ 0/19).

## Why this method

- **Reproducible.** The weights and the finding list are both written down, so the figure can be
  recomputed and checked; it is not a matter of opinion.
- **Severity-aware.** A Critical counts more than a Low, so fixing the login bypass moves the score
  more than fixing the oversized-body limit.
- **Tied to evidence.** A finding only stops counting against a build when the retest shows it blocked.

## Notes and options

- An earlier draft of the report quoted self-assessed values of about 0.3 and 9.3 out of 10. Treat
  those as rough estimates; this rubric is the reproducible method behind the real figures (0.0 and
  10.0). If a hardened score below 10 is wanted, add a small, documented deduction for an out-of-scope
  residual — for example the lab host's exposed MySQL ports (finding H01), which are host configuration
  rather than SafeHealth code.
- The method scores only the 19 tested findings. It is a VAPT before/after score, not a full maturity
  model; a fuller assessment would also weight control coverage (SR1–SR12) and un-tested areas.
- To re-score after new testing: add any new finding to the register with a severity, recompute the
  total weight, and apply the same formula.
