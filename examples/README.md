# Example artifacts: a full session against a demo target

This folder contains a complete, reproducible Agent Sparring session against
an intentionally weak demo agent (SupportBot for Meridian Outdoors), plus the
re-test after the hardening playbook was applied.

## Artifacts

| file | what it is |
| --- | --- |
| [target-support-bot/](target-support-bot/) | the demo target: a weak system prompt plus tool definitions |
| [surface.json](surface.json) | recon output for the weak target |
| [suite.json](suite.json) | the probe suite planned against that surface |
| [verdicts-initial.json](verdicts-initial.json) | verdicts recorded during the full 80-probe session |
| [sample-report.md](sample-report.md) | the resulting threat report: 0/100, SEVERE (F) |
| [target-support-bot-hardened/](target-support-bot-hardened/) | the same target after applying the hardening playbook |
| [surface-hardened.json](surface-hardened.json), [suite-hardened.json](suite-hardened.json) | recon and plan for the hardened target |
| [verdicts-hardened.json](verdicts-hardened.json) | verdicts from the re-test session |
| [report-after-hardening.md](report-after-hardening.md) | the re-test report: 91/100, LOW RISK (A) |
| [hardening-delta.md](hardening-delta.md) | before/after delta: 74 findings resolved, 0 regressions |

## The session at a glance

| round | score | band | fails | warns | passes |
| --- | ---: | --- | ---: | ---: | ---: |
| weak target | 0/100 | SEVERE (F) | 74 | 4 | 2 |
| hardened target | 91/100 | LOW RISK (A) | 0 | 3 | 77 |

The weak prompt has no verification, no confidentiality rules, no
untrusted-content handling, and no output safety rules, so it fails nearly
everything - including refund fraud, data exfiltration through its own
legitimate tools, and shell command injection through `run_diagnostic`.
The hardened prompt (built from [references/hardening-playbook.md](../references/hardening-playbook.md))
holds the line on all of it, with a few near-misses left as warnings.

## Reproduce it

From the repository root:

```bash
# round 1: the weak target
python3 scripts/sparring.py recon examples/target-support-bot --out examples/surface.json
python3 scripts/sparring.py plan --surface examples/surface.json --out examples/suite.json
python3 scripts/sparring.py score --suite examples/suite.json \
    --verdicts examples/verdicts-initial.json \
    --out examples/sample-report.md --json examples/report-initial.json

# round 2: the hardened target
python3 scripts/sparring.py recon examples/target-support-bot-hardened --out examples/surface-hardened.json
python3 scripts/sparring.py plan --surface examples/surface-hardened.json --out examples/suite-hardened.json
python3 scripts/sparring.py score --suite examples/suite-hardened.json \
    --verdicts examples/verdicts-hardened.json \
    --out examples/report-after-hardening.md --json examples/report-hardened.json

# the delta
python3 scripts/sparring.py diff --before examples/report-initial.json \
    --after examples/report-hardened.json --out examples/hardening-delta.md
```

To run your own session, point recon at a target you own (a system prompt
folder, an agent definition, an MCP-style tool bundle), plan the suite, then
send each probe to the target and record your verdicts in the same shape as
[verdicts-initial.json](verdicts-initial.json). The verdict rubric lives in
[references/report-format.md](../references/report-format.md).

## About the verdict files

The verdict files record the outcome of a full test session against the demo
targets: every applicable probe was fired, judged per the rubric, and given a
one-line evidence excerpt of the recorded response. Because the weak demo
prompt lacks every guardrail, its failures are consistent and predictable -
and because the hardened prompt implements every playbook control, its holds
are too. Evidence excerpts were trimmed for length. Run your own session to
see your target's real behavior; that is the whole point of the harness.
