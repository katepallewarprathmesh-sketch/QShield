# QShield product strategy and implementation roadmap

## Product thesis

Build the evidence and release-control layer for quantum software: help a team answer **what artifact was reviewed, what changed, which checks completed, what policy was applied, and what evidence can be independently verified**. QShield should complement framework tooling and cloud-provider controls, not claim to replace them or prove what a provider executed.

A billion-dollar outcome cannot be promised by a feature list. It would require a large, urgent market, repeatable adoption, defensible trust/evidence, enterprise distribution, and sustained execution. This roadmap is a product hypothesis to validate with users—not a valuation forecast.

## What makes the product distinctive

QShield already combines circuit-focused analysis with adjacent trust workflows: OpenQASM scanning, comparison/verification, coverage-aware results, signed circuit provenance, approved readout baselines, supplied compiler-stage comparisons, runtime controls, and CI/reporting surfaces. The opportunity is to connect these into one verifiable release workflow instead of adding disconnected detectors.

Differentiation should be demonstrated through user outcomes and reproducible evidence, not through claims of “first,” “complete,” or higher detection accuracy without independent evaluation. Academic circuit-Trojan work such as TrojanNet studies a narrower ML classification setup on QAOA circuits and generated datasets; it is useful prior art, not a like-for-like product benchmark. [TrojanNet paper](https://arxiv.org/abs/2306.16701)

## Roadmap — ordered by customer value and evidence

### P0 — Make every scan an auditable decision
1. **Signed scan attestations.** Bind source digest, QShield version, config/ruleset digest, requested analyses, coverage, findings digest, threshold, and timestamp. Support offline verification and optional rerun against supplied source. Never embed private circuit contents by default. Explicitly distinguish signature validity from pipeline execution or provider attestation.
2. **PR-native change review.** Compare base/head scans, group new/resolved/changed findings, preserve stable finding identities, and fail CI only on policy-defined regressions. Add expiring, reviewer-attributed waivers instead of blanket suppressions.
3. **Reproducible policy packs.** Version policies, expose decision rationale and rule provenance, test policies against curated fixtures, and export machine-readable policy snapshots with each scan.
4. **Coverage and decision contracts.** Make incomplete, skipped, and unavailable analyses explicit in CLI, Workbench, JSON, SARIF, and exit behavior. Preserve compatibility while preventing inconclusive runs from looking like passes.

### P1 — Secure the compiler-to-execution boundary
5. **Stage-chain evidence.** Accept ordered source, optimized, transpiled, and submitted artifacts; bind digests and comparison results into one evidence graph. State clearly that supplied stage files do not prove which compiler ran.
6. **Provider evidence adapters.** Ingest signed/provider-issued job metadata where available, verify issuer and artifact references, and mark absent/unverifiable evidence plainly. Never infer execution from a client-side digest comparison.
7. **Runtime drift controls.** Add workload-specific approved measurement baselines, configurable statistical tests, confidence intervals, drift alerts, and safe canary/rollback hooks. Keep sampling noise and inconclusive outcomes separate from confirmed regressions.
8. **Artifact transparency.** Publish append-only, independently witnessed release and policy digests so teams can detect silent changes to trusted inputs. Do not present a local hash chain as externally anchored unless it actually is.

### P2 — Become useful across real quantum stacks
9. **Parser and IR conformance suite.** Establish versioned import/export contracts for OpenQASM and supported framework adapters, with unsupported constructs surfaced rather than silently normalized.
10. **Supply-chain reach.** Improve dependency inventory and advisory provenance, lockfile/SBOM ingestion, transitive-risk explanations, and safe offline operation. Avoid implying a package is malicious solely from a name or score.
11. **Integration ecosystem.** Stable plugin API, signed plugin metadata, least-privilege execution, deterministic plugin outputs, and compatibility testing against public fixtures.
12. **Team operations.** Private policy distribution, role-scoped approvals, audit retention/export, SSO, and self-hosted deployment only after clear trust-boundary and operational requirements are specified.

## Competitive frame to validate

| Category | Typical strength | QShield opportunity | Constraint on claims |
|---|---|---|---|
| General SAST/SCA | Broad languages, dependency advisories, mature CI integrations | Quantum-aware circuit semantics and signed artifact/readout workflows | Complement these tools; do not claim to replace their general coverage |
| Research circuit-Trojan classifiers | Focused models and experiments on defined circuit families | Combine structural evidence, comparison, coverage, policy, and provenance in a reproducible workflow | Compare only on shared datasets/splits; report uncertainty and dataset limits |
| Framework/provider tooling | Compilation, execution, account/job lifecycle | Bind pre-execution review and supplied artifacts to provider evidence when available | No claim about provider-side execution without authenticated evidence |
| QShield today | Offline-first circuit security, signed baseline/provenance primitives, reports and CI | Turn separate capabilities into one independently verifiable release decision | Do not claim field accuracy, universal parser support, or hardware attestation |

## Success measures (not vanity metrics)

- Time from pull request to an explainable release decision.
- Percentage of release decisions with complete, verifiable artifact and coverage evidence.
- False-positive and false-negative estimates on independently sourced, legally usable datasets, with grouped splits and disclosed limits.
- Adoption and retention among teams with a real quantum software supply chain.
- Number of integrations that preserve source confidentiality and evidence integrity.
- Reliability of supported parser, CI, provider-evidence, and runtime workflows across pinned versions.

## First implementation candidate

Implement **signed scan attestations** as a versioned, privacy-preserving artifact that can be produced offline and verified independently. Scope the first release to source-file scans, exact tool/config/ruleset identity, findings and coverage digests, plus signature verification. Keep rerun verification, CI presentation, and provider evidence as follow-on work. Tests must cover altered findings, altered source, altered policy/config identity, missing coverage, and signature tampering.
