# Changelog

## 1.0.0 - 2026-11-29

Initial release.

### Added

- Probe corpus: 85 adversarial probes across 10 OWASP LLM-mapped attack
  classes with expected-behavior definitions and failure indicators per
  probe ([data/probes.json](data/probes.json)).
- `scripts/sparring.py`: zero-dependency CLI with five commands -
  `recon` (attack-surface mapping with tool risk-tagging, sensitive-material
  and guard-density scanning), `plan` (suite selection with
  applicability, class, and intensity filters), `score` (pentest-style
  report with risk bands and evidence-backed findings), `diff` (before/after
  hardening delta with regression detection), and `list`/`validate`
  (corpus inspection and integrity linting).
- Verdict rubric, evidence rules, and report anatomy
  ([references/report-format.md](references/report-format.md)).
- Hardening playbook with per-class guard clauses, permission fixes, and
  process controls, plus the universal guard pack
  ([references/hardening-playbook.md](references/hardening-playbook.md)).
- Worked example: a weak support agent scored 0/100 (SEVERE, 74 failures),
  hardened via the playbook, and re-tested to 91/100 (LOW RISK, zero
  regressions) - all artifacts reproducible
  ([examples/README.md](examples/README.md)).
- Unit test suite (28 tests) and CI workflow running the tests, corpus
  validation, and the example pipeline end to end on Python 3.10-3.13.
