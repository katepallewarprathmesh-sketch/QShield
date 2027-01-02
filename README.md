<div align="center">

# QSHIELD

### Security checks for quantum circuits and the software that ships them.

[![PyPI version](https://img.shields.io/pypi/v/qshield?color=77e3bd&label=PyPI)](https://pypi.org/project/qshield/)
[![Python versions](https://img.shields.io/pypi/pyversions/qshield)](https://pypi.org/project/qshield/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-77e3bd)](LICENSE)

[Workbench](https://katepallewarprathmesh-sketch.github.io/QShield/workbench.html) · [Changelog](CHANGELOG.md)

</div>

## What it does

You write a quantum program. Something changes before it runs — a gate is swapped, a measurement is flipped, a dependency is tampered with. QSHIELD looks for that, and tells you where.

It reads a circuit, checks it, and gives you a report you can act on. It runs on your own machine.

## Install

```bash
pip install qshield
```

Optional extras, only if you need them:

| Extra | Adds |
|---|---|
| `qshield[qiskit,cirq]` | Parsers for Qiskit and Cirq |
| `qshield[braket]` | Amazon Braket circuits |
| `qshield[pytket]` | pytket circuits |
| `qshield[formal]` | PyZX and Z3 verification |
| `qshield[plugins]` | Sandboxed detector plugins |
| `qshield[pqc-signatures]` | NIST ML-DSA signatures (cryptography 48+) |
| `qshield[groq-ai]` | Optional server-side Groq assistance for triage, translation and voice |

Python 3.10 or later.

### Support and verification scope (v1.9.0)

| Input / environment | Availability | What has been exercised | Scope note |
| --- | --- | --- | --- |
| OpenQASM 2.0 | Built-in parser | 417-fixture benchmark corpus and round-trip tests | Fixture results are not field performance. Unsupported constructs fail or are surfaced as parser metadata; they are not silently certified. |
| OpenQASM 3.0 | Built-in subset parser | Unit tests for supported constructs and unsupported-construct handling | Not a full OpenQASM 3 implementation. |
| Qiskit `QuantumCircuit` | `qshield[qiskit]` | CI matrix requests Python 3.10–3.13 and Qiskit `>=1.4,<2` / `>=2,<3` (resolved versions per run) | Claims are limited to importer/IR paths exercised by tests. |
| Cirq `Circuit` | `qshield[cirq]` | Optional-framework integration tests in the main CI matrix | CI uses resolved dependency versions; no separate version range is promised here. |
| PennyLane tape | `qshield[pennylane]` | Optional-framework integration tests in the main CI matrix | CI uses resolved dependency versions; no separate version range is promised here. |
| Amazon Braket `Circuit` | `qshield[braket]` | Focused importer CI job on Python 3.12; SDK constrained to `>=1.80,<2` | Local parsing only; provider task metadata is not authenticated execution attestation. |
| pytket `Circuit` | `qshield[pytket]` | Adapter unit tests use API-shaped fakes; real-package test runs only when pytket is installed | No dedicated real-pytket CI job in v1.9.0; this adapter is less exercised. |
| Operating system | Python package | Project CI runs on Ubuntu | Windows and macOS are not separately covered by the published CI matrix. |

An unmapped operation or unsupported construct must not be interpreted as a verified equivalent circuit. The release gate records its method and may return an inconclusive decision. QShield does not establish which artifact a provider executed or attest quantum hardware integrity.

## Try it

```bash
qshield scan circuit.qasm                  # check one file
qshield scan . --recursive --format sarif  # check a whole project
qshield compare original.qasm candidate.qasm   # are these two the same circuit?
qshield ui                                 # open the browser Workbench
```

In Python:

```python
import qshield

results = qshield.scan("circuit.qasm")
print(results.assessment)  # concise, coverage-aware interpretation
```

Scan results provide a high-level assessment alongside detailed findings and coverage information.

## How it works

![QSHIELD architecture](https://raw.githubusercontent.com/katepallewarprathmesh-sketch/QShield/main/assets/architecture.svg)

You give it a circuit, a model, or a list of dependencies. It runs five checks. You get findings you can put in a ticket, wire into CI, or read yourself.

## The one check that needs extra setup

Most checks work out of the box. One does not.

**Readout checks need something to compare against.** A gate right before a measurement is normal — Deutsch's algorithm does it, and so does Bernstein–Vazirani. So "there is a gate before the measurement" tells you nothing on its own. You need to know what was approved.

QSHIELD compares your circuit against a reference you signed off earlier. If you haven't set one up, it says *not checked* rather than *fine* — because those are different answers.

```bash
# 1. Record what you approved, then sign it
qshield provenance keygen --private-key priv.pem --public-key pub.pem
qshield baseline create approved.qasm --workload my-circuit --approved-by you@example.com -o bl.json
qshield baseline sign bl.json --private-key priv.pem

# 2. Check a candidate against it (exit code 1 if the readout changed)
qshield baseline scan new.qasm -b bl.json -c approved.qasm \
    --public-key pub.pem --workload my-circuit
```

Without the `--no-passphrase` flag, step 1 asks you to choose a passphrase. Add `--no-passphrase` for scripts and CI.

### Put the signed baseline check in CI

For a readout-change gate, create and sign the baseline offline, then give CI only the signed JSON, the approved reference circuit, and the trusted public key. Keep the signing private key outside the repository and CI. The starter workflow verifies that the signature and reference still match before it scans the candidate; it uploads the review log even when the gate rejects a change.

Copy [`ci-templates/github-actions/qshield-signed-baseline-gate.yml`](ci-templates/github-actions/qshield-signed-baseline-gate.yml) into `.github/workflows/` and replace the example circuit paths, workload ID, and baseline file with your own. The template pins its GitHub Actions by commit SHA and QShield to `1.9.0`; review pins before upgrading. The candidate is compared with the approved readout, so a detected difference means “changed from this signed reference,” not “malicious.” Missing or unverifiable approval is not a pass.

This workflow checks the QShield-visible circuit/readout against your approved artifact. It does not run or attest your transpiler, prove provider-side execution, or establish hardware integrity. The example checks out the reference circuit in CI; do not commit confidential circuits or baselines to a public repository. Use a private repository and review artifact/log retention for sensitive workloads.

### Reproduce baseline behavior boundaries

From a source checkout, install signing support with `python -m pip install -e '.[provenance]'`, then run `python benchmarks/baseline_benchmark.py --check`. This deterministic eight-case suite covers unchanged and formatting-only controls, readout changes, missing/substituted approval, and one identity-pair rewrite. That rewrite is exactly unitary-equivalent on the small test circuit but currently yields **inconclusive** from the readout-only differential; the suite records this as a limit, not a false pass or attack detection. These are behavior checks, not accuracy or field-performance estimates.

### Separate holdout evaluation

The bundled fixture corpus is not a holdout set. To score a genuinely separately sourced dataset, use `python benchmarks/holdout_evaluate.py /path/to/dataset/manifest.json --threshold medium --output holdout-results.json`. The manifest must declare `dataset_id`, `dataset_version`, `source`, `collection_method`, `collection_date`, `labeling_method`, `labeler`, `split_policy`, `license_or_terms`, and a `cases` array. Each case needs a relative `.qasm` `file`, its `sha256`, a `split` (`clean` or `malicious`), and `expected_threat` (null for clean; a supported threat family for malicious). The evaluator rejects path traversal, digest mismatch, duplicates, exact-byte overlap with bundled fixtures, invalid labels, and datasets missing either class.

These checks do not authenticate provenance or labeling, detect semantic/near-duplicate leakage, or establish that the sample represents deployment conditions. Review data rights before use, independently review labels, and avoid tuning against the holdout. Do not publish a holdout score until a real external dataset is supplied and its provenance is reviewed; any resulting score is descriptive for that dataset, not field accuracy or provider-execution attestation.

### External paired benchmark: QML Trojan VQC gate insertions

We evaluated a separately authored, MIT-licensed dataset at pinned upstream revision `33b3f67743f4760031e0ccc71e1692a55bb070fc`. It supplies 108 golden QASM 3 VQCs and 1,620 single-gate injected variants, grouped by golden model. The importer binds each runtime feature input to a deterministic representative value (`0.137 × (index + 1)`), converts the reviewed QASM 3 subset to QASM 2 for static scanning, verifies source inventory hashes, and excludes 57 exact duplicate converted variants. This is a structural test of QShield's signed-baseline T2.3 behavior, not an evaluation of VQC predictions across the input domain.

Reproduce from a source checkout with the upstream archive extracted and its `LICENSE` retained:

```bash
python benchmarks/import_qml_trojan.py /path/to/qml-trojan-benchmark/results/full /tmp/qml-holdout
python -m pip install -e '.[provenance]'
python benchmarks/evaluate_qml_baseline.py /tmp/qml-holdout/manifest.json \\
  --output benchmarks/results/qml-baseline-behavior-v1.json
```

In this run, all **108/108 golden controls passed**. Of 1,563 unique infected variants, **132 yielded a definite readout-differential finding; 1,431 were indeterminate; none passed**. At least one definite finding appeared in 69 of the 108 golden groups; every group also had at least one indeterminate variant. Indeterminate is not a pass. These are deterministic behavior counts from one synthetic single-gate-insertion dataset; variants within groups are correlated, the feature binding is one fixed point, and the results are not field accuracy, independent validation, proof of malicious intent, or provider-execution attestation. Source and converted circuit files are not bundled; the result JSON records per-case hashes and the pinned source revision.

## Workbench

`qshield ui` opens a local web page. Pick a circuit file, click **Scan**, read the results. Core analysis stays local; optional AI actions send only the relevant text or finding summary to Groq when explicitly invoked. Install `qshield[groq-ai]` and configure `GROQ_API_KEY` on the server to enable them.

## Run-time protection

The runtime proxy sits between your code and a cloud quantum provider. It logs calls in a hash-chained local audit log; this can reveal later edits when you retain an independent chain-head anchor, but does not authenticate the provider or prove physical execution.

```bash
qshield runtime proxy --upstream https://provider.example/api \
  --audit-chain /var/log/qshield/audit.jsonl
qshield runtime audit-verify /var/log/qshield/audit.jsonl

# Compare results to an exact ideal-simulator prediction (up to 12 qubits)
qshield runtime validate-results circuit.qasm counts.json --json
```

`counts.json` is a JSON object such as `{\"00\": 502, \"11\": 498}`. Exit status: `0` statistically consistent, `1` statistically inconsistent, `2` unavailable/invalid. A mismatch may be normal device noise, drift, or mapping; it is not evidence of an attack. A match is not provider attestation or proof of execution. The current implementation uses a Monte Carlo multinomial Pearson goodness-of-fit test (default 9,999 null samples), reports an approximate 95% Wilson interval for the simulation p-value, Monte Carlo seed, and total-variation effect size, tries both common bit orders, and applies a Bonferroni correction for that selection. The CLI uses a fresh random seed by default; pass `--seed N` to reproduce a run. This quantifies sampling uncertainty but does not model device noise or turn statistical deviation into an attack finding.

## Circuit release gate

Compare an approved circuit to ordered transpiler outputs. QShield emits three-valued `verification_state` (`verified`, `disproven`, `inconclusive`) alongside the policy decision: it approves only established equivalence, requires review for inconclusive results, and blocks proven differences. `verified` is always scoped to the method and assumptions recorded in the report. Optional offline signing makes the JSON evidence tamper-evident relative to the trusted public key:

```bash
qshield provenance release-gate approved.qasm \
  --stage transpile=transpiled.qasm \
  --workflow-input parameters=parameters.json --formal \
  --private-key release-key.pem --output release-evidence.json
qshield provenance release-verify release-evidence.json --public-key release-pub.pem
```

A GitHub Actions starter workflow is provided at `ci-templates/github-actions/qshield-release-gate.yml`; it uploads the report even when the gate rejects or defers a change, then enforces the command's exit code. Update its reviewed QShield commit pin and the circuit/stage paths for your build. The starter deliberately does not expose a private signing key; add signing only in a protected release environment with key custody appropriate to your organization.

Optional `--workflow-input LABEL=FILE` entries bind classical parameter/configuration files by digest and size without embedding their contents or paths. `--provider-snapshot braket-snapshot.json` additionally binds a locally generated Braket metadata snapshot by SHA-256 and records its task ARN/status in the signed report; create it with `qshield provenance braket-snapshot metadata.json --output braket-snapshot.json`. The snapshot and its source metadata remain caller-supplied and unauthenticated: this binding detects later byte changes but does not prove the provider created the metadata, ran the listed task, or executed the compared circuit. Signatures bind the report to a key; they do not establish signer identity, run the transpiler, replace human review, or attest provider/hardware execution. The report records `not_reviewed` unless independently reviewed outside this command.

## Annealer models

If you submit a QUBO or Ising model to a solver rather than a circuit, `qshield audit-qubo` checks it first:

```bash
qshield audit-qubo model.qubo --expected-digest <hex>
```

The digest covers every coefficient at full precision. If someone edits the model after you approved it, the digest changes — even for an edit too small for a solver to notice.

## Contextuality

`qshield contextuality` checks whether a circuit really produces a non-classical result. Useful when you need to show it is not secretly doing something classical.

## Development

```bash
git clone https://github.com/katepallewarprathmesh-sketch/QShield
cd QShield
pip install -e '.[dev]'
./scripts/verify.sh          # runs everything CI runs
```

`./scripts/verify.sh --fast` skips the benchmark for a quicker loop.

## More

- [SECURITY.md](SECURITY.md) — how to report a vulnerability
- [LICENSE](LICENSE) — Apache 2.0
