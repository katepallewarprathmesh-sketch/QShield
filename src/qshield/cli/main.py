"""QSHIELD command-line interface (typer + rich)."""

from __future__ import annotations

import math
from pathlib import Path

import numpy as np
import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from qshield import __version__
from qshield.core.config import load_config
from qshield.core.parsers import parse_file
from qshield.reporting.finding import SEVERITY_ORDER
from qshield.scanner import Scanner, ScanResults

app = typer.Typer(
    name="qshield",
    help="QSHIELD — Quantum Software Supply Chain Security Framework",
    add_completion=False,
    no_args_is_help=True,
)
console = Console()

SEVERITY_STYLE = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "blue",
    "info": "dim",
}


def _severity_badge(sev: str) -> Text:
    return Text(sev.upper(), style=SEVERITY_STYLE.get(sev, "white"))


def _render_text_summary(results: ScanResults) -> None:
    summary = results.summary
    console.print()
    console.rule("[bold]QSHIELD Scan Results[/bold]")
    console.print(
        f"Circuits scanned: [bold]{summary.circuits_scanned}[/bold]  |  "
        f"Findings: [bold]{summary.total}[/bold]  |  "
        f"([red]critical {summary.critical}[/red] / [red]high {summary.high}[/red] / "
        f"[yellow]medium {summary.medium}[/yellow] / [blue]low {summary.low}[/blue] / info {summary.info})  |  "
        f"{results.elapsed_seconds:.2f}s"
    )
    if results.warnings:
        for w in results.warnings:
            console.print(f"[dim]warning: {w}[/dim]")
    coverage = results.coverage
    coverage_color = "green" if coverage["overall_status"] == "complete" else "yellow"
    coverage_summary = coverage["summary"]
    console.print(
        f"Analysis coverage: [{coverage_color}]{coverage['overall_status']}[/{coverage_color}]  |  "
        f"circuits processed {coverage_summary['circuits_processed']}/{coverage_summary['circuits_total']}  |  "
        f"inconclusive/skipped {coverage_summary['inconclusive_pipeline_runs']}  |  "
        f"requested not started {coverage_summary['requested_pipeline_runs_not_started']}"
    )
    assessment = results.assessment
    assessment_labels = {
        "findings_present": ("red", "Findings present"),
        "findings_present_coverage_incomplete": ("red", "Findings present · coverage incomplete"),
        "no_high_or_critical_findings": ("green", "No high-severity findings"),
        "inconclusive": ("yellow", "Inconclusive"),
    }
    assessment_color, assessment_text = assessment_labels.get(assessment["status"], ("yellow", "Inconclusive"))
    console.print(f"Assessment: [{assessment_color}]{assessment_text}[/{assessment_color}]")
    if not results.findings:
        console.print("[bold green]✓ No findings above threshold[/bold green]")
        if coverage["overall_status"] != "complete":
            console.print("[yellow]Review the coverage summary above for full analysis detail.[/yellow]")
        return
    table = Table(show_header=True, header_style="bold", show_lines=False)
    table.add_column("Severity", width=10)
    table.add_column("Threat", width=6)
    table.add_column("Title", overflow="fold")
    table.add_column("Conf", justify="right", width=5)
    for f in results.findings:
        table.add_row(_severity_badge(f.severity), f.threat_type, f.title, f"{f.confidence:.2f}")
    console.print(table)


def _fail_exit_code(results: ScanResults, fail_on: str) -> int:
    return 1 if results.exceeds_fail_on(fail_on) else 0


# ==================================================================
# scan
# ==================================================================
@app.command()
def scan(
    path: Path = typer.Argument(..., help="Circuit file (.qasm) or directory to scan recursively", exists=True),
    quick: bool = typer.Option(False, "--quick", help="Static analysis only (<30s)"),
    full: bool = typer.Option(False, "--full", help="Include dynamic analysis"),
    config: str = typer.Option("default", "--config", "-c", help="Profile: default|strict|permissive|path to .qshield.yaml"),
    framework: str | None = typer.Option(None, "--framework", help="Hint: qiskit|cirq|pennylane (default: auto from extension)"),
    output_format: str = typer.Option("text", "--format", "-f", help="text|json|sarif|html|pdf"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write report to file instead of stdout"),
    fail_on: str = typer.Option("high", "--fail-on", help="critical|high|medium|low|never — exit 1 at/above this severity"),
    shots: int = typer.Option(10_000, "--shots", help="Shots for dynamic analysis"),
    signatures: Path | None = typer.Option(None, "--signatures", help="Directory of custom YAML signatures"),
    recursive: bool = typer.Option(False, "--recursive", "-r", help="Scan directory recursively for .qasm files"),
    github_actions: bool = typer.Option(False, "--github-actions", help="Emit GitHub Actions annotations"),
) -> None:
    """Scan a quantum circuit (or project) for vulnerabilities."""
    scanner = Scanner(config=config)
    files: list[Path] = []
    if path.is_dir():
        pattern = "**/*.qasm" if recursive else "*.qasm"
        files = sorted(path.glob(pattern))
        model_pattern = "**/*.qubo" if recursive else "*.qubo"
        model_files = sorted(path.glob(model_pattern))
        for model_file in model_files:
            try:
                scanner.add_qubo(model_file)
            except (ValueError, FileNotFoundError) as exc:
                console.print(f"[yellow]Skipped {model_file.name}: {exc}[/yellow]")
        if not files and not model_files:
            console.print(f"[yellow]No .qasm or .qubo files found under {path}[/yellow]")
            raise typer.Exit(code=0)
    elif path.suffix.lower() == ".qubo":
        scanner.add_qubo(path)
        files = []
    else:
        if path.suffix.lower() in (".py",):
            console.print("[yellow]Direct .py scanning is not supported (executing untrusted code is unsafe).[/yellow]")
            console.print("Use the Python API instead: qshield.Scanner().add_circuit(circuit_object)")
            raise typer.Exit(code=2)
        if framework and framework not in ("qasm", "qasm2", "auto"):
            console.print(f"[yellow]--framework {framework!r} is informational for .qasm files; only OpenQASM parsing is applied.[/yellow]")
        files = [path]

    for f in files:
        try:
            scanner.add_circuit(str(f), name=f.stem)
        except Exception as exc:
            console.print(f"[red]Failed to parse {f}: {exc}[/red]")
            raise typer.Exit(code=2) from exc

    if signatures:
        scanner.add_signatures(str(signatures))

    analyses = ["static", "supply_chain"]
    if full:
        analyses.append("dynamic")
    results = scanner.run(analyses=analyses, dynamic_shots=shots)

    if github_actions:
        for finding in results.findings:
            level = "error" if finding.severity_rank >= SEVERITY_ORDER["high"] else "warning"
            file = finding.location.source_file or str(files[0])
            line = (finding.location.gate_indices[0] + 1) if finding.location.gate_indices else 1
            print(f"::{level} file={file},line={line}::{finding.threat_type} {finding.title}")

    if output_format == "text":
        _render_text_summary(results)
        text_out = None
    elif output_format == "json":
        text_out = results.to_json()
    elif output_format == "sarif":
        text_out = results.to_sarif()
    elif output_format == "html":
        text_out = results.to_html()
    elif output_format == "pdf":
        if not output:
            console.print("[red]--format pdf requires -o/--output[/red]")
            raise typer.Exit(code=2)
        try:
            results.to_pdf(str(output))
        except RuntimeError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=2) from exc
        console.print(f"[green]Wrote {output}[/green]")
        raise typer.Exit(code=_fail_exit_code(results, fail_on))
    else:
        console.print(f"[red]Unknown format {output_format!r}[/red]")
        raise typer.Exit(code=2)

    if text_out is not None:
        if output:
            output.write_text(text_out, encoding="utf-8")
            console.print(f"[green]Wrote {output}[/green]")
        else:
            print(text_out)

    raise typer.Exit(code=_fail_exit_code(results, fail_on))


# ==================================================================
# compare
# ==================================================================
@app.command()
def compare(
    original: Path = typer.Argument(..., exists=True, help="Reference (trusted) circuit"),
    suspicious: Path = typer.Argument(..., exists=True, help="Circuit under audit"),
    tolerance: float = typer.Option(1e-6, "--tolerance"),
    formal: bool = typer.Option(False, "--formal", help="Decide equivalence with the ZX-calculus engine (pyzx)"),
    randomized: bool = typer.Option(False, "--randomized", help="Force randomized (high-probability) equivalence checking — practical to ~20 qubits"),
    samples: int = typer.Option(8, "--samples", help="Number of random inputs for --randomized"),
) -> None:
    """Compare two circuits structurally and (when small) unitarily."""
    if not math.isfinite(tolerance) or not 0 < tolerance < 1:
        console.print("[red]Tolerance must be a finite number strictly between 0 and 1[/red]")
        raise typer.Exit(code=2)
    if type(samples) is not int or not 1 <= samples <= 10_000:
        console.print("[red]Samples must be an integer from 1 to 10000[/red]")
        raise typer.Exit(code=2)
    try:
        a = parse_file(original)
        b = parse_file(suspicious)
    except Exception as exc:
        console.print(f"[red]Parse error: {exc}[/red]")
        raise typer.Exit(code=2) from exc

    table = Table(title="Circuit comparison")
    table.add_column("Metric", style="bold")
    table.add_column(original.name)
    table.add_column(suspicious.name)
    table.add_column("Match", justify="center")
    rows = [
        ("Qubits", a.num_qubits, b.num_qubits),
        ("Classical bits", a.num_classical_bits, b.num_classical_bits),
        ("Gates", len(a.gates), len(b.gates)),
        ("Depth", a.get_depth(), b.get_depth()),
    ]
    for label, va, vb in rows:
        table.add_row(label, str(va), str(vb), "[green]✓[/green]" if va == vb else "[red]✗[/red]")
    console.print(table)

    # gate multiset difference
    from collections import Counter
    ca = Counter((g.gate_name, tuple(g.qubits)) for g in a.gates)
    cb = Counter((g.gate_name, tuple(g.qubits)) for g in b.gates)
    only_a, only_b = ca - cb, cb - ca
    if only_a:
        console.print("[yellow]Only in original:[/yellow] " + ", ".join(f"{n}{list(q)}x{c}" for (n, q), c in sorted(only_a.items())))
    if only_b:
        console.print("[red]Only in suspicious:[/red] " + ", ".join(f"{n}{list(q)}x{c}" for (n, q), c in sorted(only_b.items())))

    if formal:
        from qshield.formal import zx_equivalence_check

        result = zx_equivalence_check(a, b)
        verdict = {True: "[green]EQUIVALENT[/green]", False: "[red]DIFFERENT[/red]", None: "[yellow]UNDECIDED[/yellow]"}[result.equivalent]
        console.print(f"ZX-calculus: {verdict} — {result.message} [{result.method}]")
        raise typer.Exit(code=0 if result.equivalent else 1)

    if randomized:
        from qshield.static import randomized_equivalence

        try:
            report = randomized_equivalence(a, b, num_samples=samples, seed=0)
        except Exception as exc:
            console.print(f"[red]Randomized check failed: {exc}[/red]")
            raise typer.Exit(code=2) from exc
        verdict = "[green]EQUIVALENT[/green]" if report.equivalent else "[red]DIFFERENT[/red]"
        console.print(f"Randomized check ({report.num_samples} samples, {report.num_qubits} qubits): {verdict} — {report.summary()}")
        raise typer.Exit(code=0 if report.equivalent else 1)

    # unitary comparison when feasible
    ua, ub = a.to_unitary(), b.to_unitary()
    if ua is not None and ub is not None and ua.shape == ub.shape:
        dist = float(np.linalg.norm(ua - ub))
        verdict = "[green]EQUIVALENT[/green]" if dist < tolerance else f"[red]DIFFERENT[/red] (‖ΔU‖={dist:.3e})"
        console.print(f"Unitary distance: {dist:.3e} → {verdict}")
        raise typer.Exit(code=0 if dist < tolerance else 1)

    # dense unitary out of reach: fall back to randomized checking (strong statistical evidence)
    if a.num_qubits <= 22:
        from qshield.static import randomized_equivalence

        try:
            report = randomized_equivalence(a, b, num_samples=samples, seed=0)
        except Exception as exc:
            console.print(f"[yellow]UNDECIDED — randomized fallback unavailable ({exc})[/yellow]")
            console.print("[dim]No equivalence method produced a verdict; matching gate structure is not proof of equivalence.[/dim]")
            raise typer.Exit(code=2) from exc
        verdict = "[green]EQUIVALENT[/green]" if report.equivalent else "[red]DIFFERENT[/red]"
        console.print(f"Randomized check ({report.num_samples} samples, {report.num_qubits} qubits): {verdict} — {report.summary()}")
        console.print("[dim]High-probability equivalence via polynomial identity testing; add --formal for a decision procedure.[/dim]")
        raise typer.Exit(code=0 if report.equivalent else 1)
    console.print("[yellow]UNDECIDED — no exact or randomized equivalence method was available[/yellow]")
    console.print("[dim]Matching gate structure is not proof of equivalence.[/dim]")
    raise typer.Exit(code=2)


# ==================================================================
# verify
# ==================================================================
@app.command()
def verify(
    circuit: Path = typer.Argument(..., exists=True),
    expected_unitary: Path = typer.Option(..., "--expected-unitary", help=".npy file with the expected unitary matrix"),
    tolerance: float = typer.Option(1e-6, "--tolerance"),
    config: str = typer.Option("default", "--config", "-c"),
) -> None:
    """Verify a circuit's unitary against an expected matrix."""
    cfg = load_config(config)
    from qshield.static.unitary_verifier import UnitaryVerifier

    try:
        ir = parse_file(circuit)
    except Exception as exc:
        console.print(f"[red]Parse error: {exc}[/red]")
        raise typer.Exit(code=2) from exc
    try:
        expected = np.load(expected_unitary)
    except Exception as exc:
        console.print(f"[red]Cannot load unitary .npy: {exc}[/red]")
        raise typer.Exit(code=2) from exc

    verifier = UnitaryVerifier(max_qubits=cfg.unitary_max_qubits)
    report = verifier.verify_equivalence(ir, expected, tolerance)
    style = {"equivalent": "green", "close": "yellow", "different": "red", "uncomputable": "yellow"}[report.result.value]
    console.print(f"{report.result.value.upper()} — {report.message}", style=style)
    raise typer.Exit(code=0 if report.ok else 1)


# ==================================================================
# supply chain
# ==================================================================
@app.command(name="audit-deps")
def audit_deps(
    requirements: Path = typer.Option(..., "--requirements", help="requirements.txt to audit", exists=True),
    config: str = typer.Option("default", "--config", "-c"),
) -> None:
    """Audit a requirements.txt for quantum supply-chain risks."""
    from qshield.static.dependency_scanner import DependencyScanner

    report = DependencyScanner().scan_requirements(requirements.read_text(encoding="utf-8"))
    console.print(f"Audited {len(report.packages)} package(s)")
    if not report.findings:
        console.print("[bold green]✓ No dependency findings[/bold green]")
        raise typer.Exit(code=0)
    table = Table(title="Dependency findings")
    table.add_column("Severity")
    table.add_column("Package")
    table.add_column("Issue")
    table.add_column("Detail")
    for f in report.findings:
        table.add_row(f.severity.upper(), f"{f.package} {f.version or ''}", f.issue, f.detail)
    console.print(table)
    raise typer.Exit(code=0 if report.ok else 1)


@app.command(name="audit-package")
def audit_package_cmd(
    package_name: str = typer.Argument(..., help="PyPI package name to audit"),
    version: str = typer.Option("latest", "--version"),
) -> None:
    """Audit a single package (typosquatting + embedded advisories)."""
    from qshield.static.dependency_scanner import DependencyScanner

    text = f"{package_name}=={version}" if version != "latest" else package_name
    report = DependencyScanner().scan_requirements(text)
    if not report.findings:
        console.print(f"[green]✓ {package_name}: no findings[/green]")
        raise typer.Exit(code=0)
    for f in report.findings:
        console.print(f"[red]{f.severity.upper()}[/red] {f.package}: {f.detail}")
    raise typer.Exit(code=1)


# ==================================================================
# configuration
# ==================================================================
_CONFIG_TEMPLATE = """# .qshield.yaml — QSHIELD configuration
general:
  verbose: false
  parallel: true
  timeout: 3600

analysis:
  static:
    check_dead_qubits: true
    check_gate_cancellation: true
    check_entanglement_anomaly: true
    check_parameter_anomaly: true
    check_gate_count_heuristic: true
    check_measurement_basis: true
    unitary_verification: true
    unitary_max_qubits: 12
    unitary_tolerance: 1.0e-6
  dynamic: false        # requires simulators
  formal: false         # requires pyzx

thresholds:
  max_parameter_precision: 10
  min_qubit_activity: 2
  gate_count_multiplier: 2.0
  js_divergence_threshold: 0.05
  min_confidence: 0.5

reporting:
  format: json
  output: stdout

ci:
  fail_on: high

license_policy:
  allowed_licenses: [Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Python-2.0, Unlicense, MPL-2.0]

signatures:
  use_builtin: true
  use_community: false  # opt-in: qshield sig update --offline installs the bundled pack first
  custom_paths: []

profiles:
  strict:
    thresholds:
      max_parameter_precision: 6
      min_qubit_activity: 3
      gate_count_multiplier: 1.5
      min_confidence: 0.3
  permissive:
    thresholds:
      max_parameter_precision: 15
      min_qubit_activity: 1
      gate_count_multiplier: 3.0
      min_confidence: 0.8
"""


@app.command(name="init-config")
def init_config(
    output: Path = typer.Argument(Path(".qshield.yaml"), help="Where to write the template"),
) -> None:
    """Write a .qshield.yaml template to the current directory."""
    output.write_text(_CONFIG_TEMPLATE, encoding="utf-8")
    console.print(f"[green]Wrote {output}[/green]")


# ==================================================================
# signature database (offline)
# ==================================================================
db_app = typer.Typer(help="Interact with the signature database")
app.add_typer(db_app, name="db")


@db_app.command("search")
def db_search(query: str = typer.Argument(..., help="Search term")) -> None:
    from qshield.signatures import builtin_signatures

    q = query.lower()
    hits = [
        s for s in builtin_signatures()
        if q in (s.name + " " + s.description + " " + s.threat_type).lower()
    ]
    if not hits:
        console.print(f"No signatures matching {query!r}")
        raise typer.Exit(code=0)
    table = Table(title=f"Signatures matching {query!r}")
    table.add_column("ID")
    table.add_column("Severity")
    table.add_column("Threat")
    table.add_column("Name")
    for s in hits:
        table.add_row(s.id, s.severity, s.threat_type, s.name)
    console.print(table)


@db_app.command("list")
def db_list() -> None:
    from qshield.signatures import builtin_signatures

    table = Table(title="Built-in QSHIELD signatures")
    table.add_column("ID")
    table.add_column("Severity")
    table.add_column("Threat")
    table.add_column("Name")
    for s in builtin_signatures():
        table.add_row(s.id, s.severity, s.threat_type, s.name)
    console.print(table)


# ==================================================================
# community signature pack (spec M3.4: authoring, testing, auto-update)
# ==================================================================
sig_app = typer.Typer(help="Community signature pack: author, test, update")
app.add_typer(sig_app, name="sig")

runtime_app = typer.Typer(help="Runtime cloud-API monitor (interceptor proxy, M4.1)")
app.add_typer(runtime_app, name="runtime")

provenance_app = typer.Typer(help="Create and verify circuit provenance and provider metadata snapshots")
app.add_typer(provenance_app, name="provenance")

from qshield.cli.baseline_cli import baseline_app  # noqa: E402 - registered after app exists

app.add_typer(baseline_app, name="baseline")


@provenance_app.command("keygen")
def provenance_keygen(
    private_key: Path = typer.Option(..., "--private-key", help="Output PEM private-key path (created securely; never overwritten)"),
    public_key: Path = typer.Option(..., "--public-key", help="Output PEM public-key path (never overwritten)"),
    algorithm: str = typer.Option("Ed25519", "--algorithm", help="Ed25519 or ML-DSA-44, ML-DSA-65, ML-DSA-87"),
    no_passphrase: bool = typer.Option(False, "--no-passphrase", help="Write an unencrypted private key (not recommended)"),
) -> None:
    """Generate an Ed25519 or post-quantum ML-DSA keypair for offline signing."""
    from qshield.provenance import ProvenanceError, generate_keypair

    passphrase = None
    if not no_passphrase:
        entered = typer.prompt("Private-key passphrase", hide_input=True, confirmation_prompt=True)
        if not entered:
            console.print("[red]Passphrase must not be empty; use --no-passphrase explicitly to opt out.[/red]")
            raise typer.Exit(code=2)
        passphrase = entered.encode("utf-8")
    try:
        key_id = generate_keypair(private_key, public_key, passphrase=passphrase, algorithm=algorithm)
    except ProvenanceError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    if no_passphrase:
        console.print("[yellow]Warning: private key is unencrypted; protect it from disclosure.[/yellow]")
    console.print(f"[green]Created {algorithm} keypair[/green] (key_id={key_id})")
    console.print(f"Private key: {private_key}")
    console.print(f"Public key:  {public_key}")


@provenance_app.command("create")
def provenance_create(
    circuit: Path = typer.Argument(..., exists=True, dir_okay=False, help="OpenQASM 2/3 source file"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write manifest here (default: stdout)"),
) -> None:
    """Create an unsigned provenance manifest for an OpenQASM circuit."""
    import json

    from qshield.provenance import ProvenanceError, create_manifest, write_manifest

    try:
        manifest = create_manifest(circuit)
        if output is None:
            typer.echo(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            write_manifest(output, manifest)
            console.print(f"[green]Wrote unsigned provenance manifest:[/green] {output}")
    except (OSError, ProvenanceError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc


@provenance_app.command("braket-snapshot")
def provenance_braket_snapshot(
    metadata: Path = typer.Argument(..., exists=True, dir_okay=False, help="JSON exported from AwsQuantumTask.metadata()"),
    output: Path = typer.Option(..., "--output", "-o", help="New snapshot JSON file (never overwrites)"),
) -> None:
    """Create a local snapshot of caller-supplied, unverified Braket metadata."""
    from qshield.provenance import BraketSnapshotError, create_braket_snapshot_file

    try:
        snapshot = create_braket_snapshot_file(metadata, output)
    except (OSError, BraketSnapshotError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    console.print(f"[yellow]Wrote unverified provider metadata snapshot:[/yellow] {output}")
    console.print(f"Task: {snapshot['task']['quantum_task_arn']}")
    console.print("No AWS request was made. Review provider identifiers before sharing this file.")


@provenance_app.command("sign")
def provenance_sign(
    manifest_path: Path = typer.Argument(..., exists=True, dir_okay=False, help="Unsigned provenance JSON file"),
    private_key: Path = typer.Option(..., "--private-key", help="Ed25519 or ML-DSA PEM private key"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Output path (default: replace manifest in place)"),
) -> None:
    """Sign a provenance manifest offline using the private key's algorithm."""
    from qshield.provenance import (
        PrivateKeyPassphraseRequired,
        ProvenanceError,
        load_manifest,
        sign_manifest,
        write_manifest,
    )

    try:
        manifest = load_manifest(manifest_path)
        key_pem = private_key.read_bytes()
        try:
            signed = sign_manifest(manifest, key_pem)
        except PrivateKeyPassphraseRequired:
            entered = typer.prompt("Private-key passphrase", hide_input=True)
            signed = sign_manifest(manifest, key_pem, passphrase=entered.encode("utf-8"))
        target = output or manifest_path
        in_place = target.resolve() == manifest_path.resolve()
        write_manifest(target, signed, overwrite=in_place)
        console.print(f"[green]Signed provenance manifest:[/green] {target}")
        console.print(f"Signer: {signed['signature']['key_id']}")
    except (OSError, ProvenanceError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc


@provenance_app.command("verify")
def provenance_verify(
    manifest_path: Path = typer.Argument(..., exists=True, dir_okay=False, help="Signed provenance JSON file"),
    public_key: Path = typer.Option(..., "--public-key", help="Trusted Ed25519 or ML-DSA PEM public key"),
    circuit: Path | None = typer.Option(None, "--circuit", exists=True, dir_okay=False, help="Also check a local source file against the manifest"),
) -> None:
    """Verify an offline provenance signature and optionally its source circuit."""
    from qshield.provenance import ProvenanceError, load_manifest, verify_manifest

    try:
        manifest = load_manifest(manifest_path)
        result = verify_manifest(manifest, public_key.read_bytes(), circuit_path=circuit)
    except (OSError, ProvenanceError) as exc:
        console.print(f"[red]Verification failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]Signature valid ({manifest['signature']['algorithm']})[/green]")
    console.print(f"Signer: {result.key_id}")
    console.print(f"Circuit SHA-256: {result.circuit_sha256}")
    if circuit is not None:
        console.print("[green]Source and canonical circuit digests match[/green]")


@provenance_app.command("release-gate")
def provenance_release_gate(
    original: Path = typer.Argument(..., exists=True, dir_okay=False, help="Approved pre-transpilation OpenQASM circuit"),
    stage: list[str] = typer.Option([], "--stage", help="Pass output as LABEL=FILE; repeat in pipeline order"),
    workflow_input: list[str] = typer.Option([], "--workflow-input", help="Bind a classical/config input by digest as LABEL=FILE; repeat as needed"),
    provider_snapshot: Path | None = typer.Option(
        None, "--provider-snapshot", help="Bind a local unverified Braket task snapshot by digest"
    ),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write reviewable JSON evidence here"),
    private_key: Path | None = typer.Option(None, "--private-key", help="Optionally sign evidence with Ed25519 or ML-DSA PEM key"),
    formal: bool = typer.Option(False, "--formal", help="Prefer ZX-calculus before bounded exact-unitary checks"),
    tolerance: float = typer.Option(1e-6, "--tolerance", help="Frobenius tolerance for exact-unitary comparisons"),
) -> None:
    """Gate circuit releases: approve proven-equivalent changes; otherwise require review or block."""
    import json

    from qshield.provenance.transforms import TransformReportError, build_transform_report

    stages: list[tuple[str, Path]] = []
    for value in stage:
        if "=" not in value:
            console.print(f"[red]Invalid --stage {value!r}; expected LABEL=FILE[/red]")
            raise typer.Exit(code=2)
        label, file_text = value.split("=", 1)
        if not label or not file_text:
            console.print(f"[red]Invalid --stage {value!r}; expected LABEL=FILE[/red]")
            raise typer.Exit(code=2)
        stages.append((label, Path(file_text)))
    workflow_inputs: list[tuple[str, Path]] = []
    for value in workflow_input:
        if "=" not in value:
            console.print(f"[red]Invalid --workflow-input {value!r}; expected LABEL=FILE[/red]")
            raise typer.Exit(code=2)
        label, file_text = value.split("=", 1)
        if not label or not file_text:
            console.print(f"[red]Invalid --workflow-input {value!r}; expected LABEL=FILE[/red]")
            raise typer.Exit(code=2)
        workflow_inputs.append((label, Path(file_text)))
    try:
        report = build_transform_report(
            original, stages, tolerance=tolerance, prefer_formal=formal, workflow_inputs=workflow_inputs,
            provider_snapshot=provider_snapshot,
        )
    except (OSError, TransformReportError) as exc:
        console.print(f"[red]Release gate could not evaluate:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    status = report["overall_status"]
    decision = {"equivalent": "approved", "inconclusive": "review_required", "not_equivalent": "blocked"}[status]
    verification_state = {
        "equivalent": "verified",
        "not_equivalent": "disproven",
        "inconclusive": "inconclusive",
    }[status]
    report["release_gate"] = {
        "decision": decision,
        "verification_state": verification_state,
        "policy": "approve only when every supplied transformation is established equivalent; inconclusive requires human review",
        "review_status": "not_reviewed",
        "evidence_level": "E3" if status == "equivalent" else "E1",
        "limitations": [
            "QShield compares supplied circuit files; it does not run or attest the transpiler/build pipeline.",
            "A signature can authenticate this report's signer, not independently prove the reported computation or provider execution.",
            "Human approval is not implied by an equivalent result; this is a technical gate decision only.",
        ],
    }
    if private_key is not None:
        from qshield.provenance import PrivateKeyPassphraseRequired, ProvenanceError, sign_release_evidence

        try:
            pem = private_key.read_bytes()
            try:
                report = sign_release_evidence(report, pem)
            except PrivateKeyPassphraseRequired:
                entered = typer.prompt("Private-key passphrase", hide_input=True)
                report = sign_release_evidence(report, pem, passphrase=entered.encode("utf-8"))
        except (OSError, ProvenanceError) as exc:
            console.print(f"[red]Could not sign release evidence:[/red] {exc}")
            raise typer.Exit(code=2) from exc
    rendered = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if output is None:
        typer.echo(rendered, nl=False)
    else:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        console.print(f"Wrote release evidence: {output}")
    if "signature" in report:
        console.print(f"Signed evidence: {report['signature']['algorithm']} {report['signature']['key_id']}")
    console.print(f"Release gate: {decision.upper()}")
    raise typer.Exit(code={"approved": 0, "blocked": 1, "review_required": 2}[decision])


@provenance_app.command("release-verify")
def provenance_release_verify(
    report_path: Path = typer.Argument(..., exists=True, dir_okay=False, help="Signed release-gate JSON evidence"),
    public_key: Path = typer.Option(..., "--public-key", help="Trusted Ed25519 or ML-DSA PEM public key"),
) -> None:
    """Verify a QShield release-gate evidence signature; does not approve the release."""
    import json

    from qshield.provenance import ProvenanceError, verify_release_evidence

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            console.print("[red]Release evidence verification failed:[/red] expected a JSON object")
            raise typer.Exit(code=1)
        signer = verify_release_evidence(report, public_key.read_bytes())
    except (OSError, UnicodeError, json.JSONDecodeError, ProvenanceError) as exc:
        console.print(f"[red]Release evidence verification failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]Signature valid ({signer['algorithm']})[/green]")
    console.print(f"Signer key ID: {signer['key_id']}")
    console.print(f"Recorded gate decision: {report['release_gate']['decision']}")
    console.print("Signature validity is not provider attestation, execution proof, or human review.")


@provenance_app.command("transform-report")
def provenance_transform_report(
    original: Path = typer.Argument(..., exists=True, dir_okay=False, help="Pre-transpilation OpenQASM circuit"),
    stage: list[str] = typer.Option([], "--stage", help="Pass output as LABEL=FILE; repeat in pipeline order"),
    workflow_input: list[str] = typer.Option([], "--workflow-input", help="Bind a classical/config input by digest as LABEL=FILE; repeat as needed"),
    tolerance: float = typer.Option(1e-6, "--tolerance", help="Frobenius tolerance for bounded exact-unitary comparison"),
    formal: bool = typer.Option(False, "--formal", help="Try ZX-calculus before exact-unitary fallback"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write JSON report here (default: stdout)"),
) -> None:
    """Compare supplied pre/post-transpilation stages with explicit inconclusive results."""
    import json

    from qshield.provenance.transforms import TransformReportError, build_transform_report

    parsed_stages: list[tuple[str, Path]] = []
    for value in stage:
        if "=" not in value:
            console.print(f"[red]Invalid --stage {value!r}; expected LABEL=FILE[/red]")
            raise typer.Exit(code=2)
        label, path_text = value.split("=", 1)
        if not label or not path_text:
            console.print(f"[red]Invalid --stage {value!r}; expected LABEL=FILE[/red]")
            raise typer.Exit(code=2)
        parsed_stages.append((label, Path(path_text)))

    parsed_inputs: list[tuple[str, Path]] = []
    for value in workflow_input:
        if "=" not in value:
            console.print(f"[red]Invalid --workflow-input {value!r}; expected LABEL=FILE[/red]")
            raise typer.Exit(code=2)
        label, path_text = value.split("=", 1)
        if not label or not path_text:
            console.print(f"[red]Invalid --workflow-input {value!r}; expected LABEL=FILE[/red]")
            raise typer.Exit(code=2)
        parsed_inputs.append((label, Path(path_text)))

    try:
        report = build_transform_report(
            original, parsed_stages, tolerance=tolerance, prefer_formal=formal, workflow_inputs=parsed_inputs
        )
        rendered = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        if output is None:
            typer.echo(rendered, nl=False)
        else:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
            console.print(f"[green]Wrote transformation report:[/green] {output}")
    except (OSError, TransformReportError) as exc:
        console.print(f"[red]Could not build transformation report:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    status = report["overall_status"]
    if status == "not_equivalent":
        console.print("[red]Transformation report: NOT EQUIVALENT[/red]")
        raise typer.Exit(code=1)
    if status == "inconclusive":
        console.print("[yellow]Transformation report: INCONCLUSIVE[/yellow]")
        raise typer.Exit(code=2)
    console.print("[green]Transformation report: EQUIVALENT[/green]")

# ==================================================================
# ai (optional Groq cloud integration)
# ==================================================================
ai_app = typer.Typer(
    help="AI-powered finding explanations and remediation prioritization via Groq cloud. Sends finding summaries to Groq's cloud API. Requires pip install 'qshield[groq-ai]' and GROQ_API_KEY."
)
app.add_typer(ai_app, name="ai")

_AI_DISCLAIMER = "[dim]AI-assisted review via Groq cloud. Use alongside QSHIELD findings.[/dim]"


@ai_app.command("triage")
def ai_triage(
    circuit: Path = typer.Argument(..., help="Circuit file (.qasm) to analyze", exists=True),
    speak: Path | None = typer.Option(None, "--speak", help="Also synthesize the triage in English and save to this .wav file"),
    language: str = typer.Option("en-US", "--lang", help="English TTS language code for --speak"),
    speaker: str = typer.Option("hannah", "--speaker", help="Groq Orpheus English voice"),
) -> None:
    """Explain QSHIELD findings in plain English and prioritize remediation."""
    from qshield import ai as qai

    try:
        payload = qai.scan_findings(circuit)
        console.print(_AI_DISCLAIMER)
        console.print(f"[dim]Sending {len(payload['findings'])} finding(s) summary to Groq AI (raw circuit is NOT sent)…[/dim]")
        reply = qai.triage(payload)
    except qai.GroqUnavailable as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    console.rule("[bold]QSHIELD AI Triage[/bold]")
    console.print(reply)
    if speak is not None:
        try:
            qai.speak(reply[:1500], speak, language_code=language, speaker=speaker)
            console.print(f"[green]Speech saved to {speak}[/green]")
        except Exception as exc:
            console.print(f"[red]TTS failed: {exc}[/red]")
            raise typer.Exit(code=2) from exc


@ai_app.command("speak")
def ai_speak(
    text: str = typer.Argument(..., help="Text to synthesize"),
    out: Path = typer.Option(Path("qshield-speech.wav"), "--out", "-o", help="Output audio file"),
    language: str = typer.Option("en-US", "--lang", help="English language code (en-US)"),
    speaker: str = typer.Option("hannah", "--speaker", help="Groq Orpheus English voice"),
) -> None:
    """Text to speech via Groq Orpheus (English). Saves an audio file."""
    from qshield import ai as qai

    try:
        path = qai.speak(text, out, language_code=language, speaker=speaker)
    except qai.GroqUnavailable as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    console.print(f"[green]Saved {path}[/green]")


@ai_app.command("listen")
def ai_listen(
    audio: Path = typer.Argument(..., help="Audio file to transcribe (.wav etc.)", exists=True),
    mode: str = typer.Option("transcribe", "--mode", help="transcribe|translate|verbatim|translit|codemix"),
) -> None:
    """Speech to text via Groq Whisper (cloud). Prints the transcript."""
    from qshield import ai as qai

    try:
        transcript = qai.listen(audio, mode=mode)
    except qai.GroqUnavailable as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    console.print(transcript)


@ai_app.command("report")
def ai_report(
    circuit: Path = typer.Argument(..., help="Circuit file (.qasm) to analyze", exists=True),
    to: str = typer.Option("hi", "--to", help="Target language name/code, e.g. Hindi, Marathi, Telugu"),
    out: Path | None = typer.Option(None, "--out", "-o", help="Also write the translated report to this file"),
) -> None:
    """Translate a short audit report into an Indian language (Groq chat translation)."""
    from qshield import ai as qai

    try:
        payload = qai.scan_findings(circuit)
        summary_en = qai.english_report(payload)
        console.rule("[bold]Report (English)[/bold]")
        console.print(summary_en)
        console.print(_AI_DISCLAIMER)
        translated = qai.translate(summary_en, target_language_code=to, source_language_code="en-IN")
    except qai.GroqUnavailable as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    console.rule(f"[bold]Report ({to})[/bold]")
    console.print(translated)
    if out is not None:
        out.write_text(translated, encoding="utf-8")
        console.print(f"[green]Saved {out}[/green]")


_ID_RE = __import__("re").compile(r"^QSig-(\d{4})-(\d{4})$")
_ROOT = Path(__file__).resolve().parents[3]


def _next_community_id() -> str:
    """Next free QSig id across builtin pack, bundled community pack and user pack."""
    import contextlib
    import datetime as _dt

    from qshield.signatures import builtin_signatures

    used: set[str] = set()
    with contextlib.suppress(Exception):
        used.update(s.id for s in builtin_signatures())
    used.update(f.stem for f in pack_dir_globs())
    current_year = _dt.date.today().year
    max_used_year = max((int(m.group(1)) for s in used if (m := _ID_RE.match(s))), default=0)
    year = max(current_year, max_used_year)
    seqs = sorted(int(m.group(2)) for s in used
                  if (m := _ID_RE.match(s)) and int(m.group(1)) == year)
    return f"QSig-{year}-{(seqs[-1] if seqs else 0) + 1:04d}"


def pack_dir_globs():
    from qshield.signatures.updater import bundled_community_dir, user_community_dir

    for pack in (bundled_community_dir(), user_community_dir()):
        if pack.exists():
            yield from pack.glob("*.yaml")
            yield from pack.glob("*.yml")


@sig_app.command("id-suggest")
def sig_id_suggest() -> None:
    """Print the next free community signature id."""
    console.print(_next_community_id())


@sig_app.command("new")
def sig_new(
    threat_type: str = typer.Argument(..., help="Threat type T<1-4>.<1-4>"),
    severity: str = typer.Option("medium", "--severity", help="critical|high|medium|low|info"),
    name: str = typer.Option("", "--name", help="Short human name"),
    out: Path | None = typer.Option(None, "--out", help="Output path (default ./<id>.yaml)"),
    force: bool = typer.Option(False, "--force", help="Overwrite existing file"),
) -> None:
    """Scaffold a new community signature template with a free id."""
    import re as _re

    from qshield.signatures.loader import VALID_SEVERITIES

    if severity.lower() not in VALID_SEVERITIES:
        console.print(f"[red]Invalid severity {severity!r}; expected one of {sorted(VALID_SEVERITIES)}[/red]")
        raise typer.Exit(code=2)
    if not _re.match(r"^T[1-4]\.[1-4]$", threat_type):
        console.print(f"[red]Invalid threat_type {threat_type!r}; expected T<1-4>.<1-4>[/red]")
        raise typer.Exit(code=2)

    sig_id = _next_community_id()
    template = f'''id: "{sig_id}"
name: "{name or 'Describe the pattern'}"
version: "1.0"
author: "Your Name <you@example.org>"
date: "{__import__('datetime').date.today().isoformat()}"
severity: "{severity.lower()}"
threat_type: "{threat_type}"
description: |
  One paragraph: what this detects, why, and why it is NOT a false positive
  generator. State the corpus TPR/FPR you measured with 'qshield sig test'.
detection:
  method: "structural"
  structural_pattern:
    type: "gate_sequence_inverse"   # gate_sequence_inverse | leaf_ancilla | parameter_grid_encoding | measurement_basis | micro_rotation_spread
    window: 8
    tolerance: 1.0e-6
references:
  - "spec://QSHIELD/2.1#{threat_type}"
false_positive_probability: 0.5
remediation: "What the operator should do when this fires."
'''
    out = out or Path(f"./{sig_id}.yaml")
    if out.exists() and not force:
        console.print(f"[red]Refusing to overwrite {out} (use --force)[/red]")
        raise typer.Exit(code=2)
    out.write_text(template, encoding="utf-8")
    console.print(f"[green]Wrote {out}[/green] — fill it in, then:")
    console.print(f"  qshield sig validate {out}")
    console.print(f"  qshield sig test {out} --min-tpr 0.5 --max-fpr 0.1")


@sig_app.command("validate")
def sig_validate(target: Path = typer.Argument(..., help="Signature YAML file or directory")) -> None:
    """Validate one signature or a whole directory against the schema."""
    from qshield.signatures.loader import load_directory, load_signature

    try:
        sigs = load_directory(target) if target.is_dir() else [load_signature(target)]
    except Exception as exc:
        console.print(f"[red]INVALID: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    table = Table(title=f"Validated {len(sigs)} signature(s) in {target}")
    for col in ("ID", "Severity", "Threat", "Method", "Name"):
        table.add_column(col)
    for s in sigs:
        table.add_row(s.id, s.severity, s.threat_type, s.method, s.name)
    console.print(table)


@sig_app.command("test")
def sig_test(
    signature: Path = typer.Argument(..., help="Signature YAML to evaluate"),
    malicious_dir: Path | None = typer.Option(None, "--malicious-dir", help="Defaults to the repo malicious corpus"),
    clean_dir: Path | None = typer.Option(None, "--clean-dir", help="Defaults to the repo clean corpus"),
    min_tpr: float = typer.Option(0.5, "--min-tpr", help="Fail if malicious detection rate is below this"),
    max_fpr: float = typer.Option(0.1, "--max-fpr", help="Fail if clean fire rate exceeds this"),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON instead of a table"),
) -> None:
    """Measure a signature's TPR (malicious) and FPR (clean). The community quality gate."""
    import json as _json

    from qshield.core.parsers import parse_any
    from qshield.signatures.loader import load_signature
    from qshield.signatures.matcher import SignatureMatcher

    sig = load_signature(signature)
    matcher = SignatureMatcher([sig])

    mal_dir = malicious_dir or (_ROOT / "tests/fixtures/malicious_circuits")
    cl_dir = clean_dir or (_ROOT / "tests/fixtures/clean_circuits")

    def run(d: Path):
        n = hit = 0
        errors = 0
        for path in sorted(d.glob("*.qasm")):
            try:
                ir = parse_any(str(path))
            except Exception:
                errors += 1
                continue
            n += 1
            if any(f.signature_id == sig.id for f in matcher.match(ir)):
                hit += 1
        return hit, n, errors

    mal_hit, mal_n, mal_err = run(mal_dir)
    cl_hit, cl_n, cl_err = run(cl_dir)
    tpr = mal_hit / mal_n if mal_n else 0.0
    fpr = cl_hit / cl_n if cl_n else 0.0

    passed = not (tpr < min_tpr or fpr > max_fpr)
    if json_out:
        console.print(_json.dumps({
            "signature": sig.id, "tpr": round(tpr, 4), "fpr": round(fpr, 4),
            "malicious": {"detected": mal_hit, "total": mal_n, "skipped": mal_err},
            "clean": {"flagged": cl_hit, "total": cl_n, "skipped": cl_err},
            "min_tpr": min_tpr, "max_fpr": max_fpr, "result": "PASS" if passed else "FAIL",
        }, indent=2))
    else:
        table = Table(title=f"Signature {sig.id} vs corpus")
        table.add_column("Set")
        table.add_column("Flagged")
        table.add_column("Total")
        table.add_column("Rate")
        table.add_row("malicious", str(mal_hit), str(mal_n), f"{tpr:.3f} (min {min_tpr})")
        table.add_row("clean", str(cl_hit), str(cl_n), f"{fpr:.3f} (max {max_fpr})")
        console.print(table)
        if mal_err or cl_err:
            console.print(f"[yellow]skipped {mal_err} malformed malicious + {cl_err} clean fixtures[/yellow]")

    if not passed:
        if not json_out:
            console.print(f"[red]FAIL: TPR {tpr:.3f} < {min_tpr} or FPR {fpr:.3f} > {max_fpr}[/red]")
        raise typer.Exit(code=1)
    if not json_out:
        console.print("[green]PASS[/green]")


@sig_app.command("update")
def sig_update(
    url: str | None = typer.Option(None, "--url", help="Manifest URL (or QSHIELD_SIGNATURE_REPO; default: canonical pack)"),
    offline: bool = typer.Option(False, "--offline", help="Install the pack bundled with this release (no network)"),
    install_dir: Path | None = typer.Option(None, "--install-dir", help="Defaults to ~/.qshield/signatures/community"),
) -> None:
    """Fetch, verify (sha256 + schema) and install the community pack. Rollback-safe."""
    from qshield.signatures import updater

    try:
        report = updater.update(url=url, install_dir=install_dir, offline=offline)
    except updater.UpdateError as exc:
        console.print(f"[red]Update failed: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    if not report.ok:
        for err in report.errors:
            console.print(f"[red]  - {err}[/red]")
        console.print("[red]Pack rejected; existing installation untouched.[/red]")
        raise typer.Exit(code=1)
    console.print(f"[green]Installed community pack {report.pack_version} "
                  f"({report.installed_files} files) from {report.source}[/green]")
    console.print(f"  into {report.install_dir}")
    console.print("  enable it with [bold]signatures:\n  use_community: true[/bold] in .qshield.yaml (spec default is false)")
    if report.backup_dir:
        console.print(f"  previous pack kept at {report.backup_dir} (rollback: qshield sig rollback)")


@sig_app.command("rollback")
def sig_rollback(
    install_dir: Path | None = typer.Option(None, "--install-dir"),
) -> None:
    """Restore the previous community pack (kept as <dir>.bak)."""
    from qshield.signatures import updater

    if updater.rollback(install_dir):
        console.print("[green]Rolled back to the previous community pack[/green]")
    else:
        console.print("[yellow]No backup to roll back to[/yellow]")
        raise typer.Exit(code=1)


@sig_app.command("status")
def sig_status(
    install_dir: Path | None = typer.Option(None, "--install-dir"),
) -> None:
    """Show which community pack is installed and what it contains."""
    from qshield.signatures import community as _community
    from qshield.signatures import updater

    status = updater.installed_status(install_dir)
    if not status["installed"]:
        console.print(f"[yellow]No community pack installed at {status['install_dir']}[/yellow]")
        console.print("  run: qshield sig update --offline")
        raise typer.Exit(code=0)
    console.print(f"installed pack {status['pack_version']} at {status['install_dir']}")
    console.print(f"  {status['files']} signature(s): {', '.join(status['signatures']) or '(empty pack)'}")
    errors = _community.verify_pack(Path(status["install_dir"]))
    if errors:
        for err in errors:
            console.print(f"[red]  drift: {err}[/red]")
        raise typer.Exit(code=1)
    console.print("[green]  sha256 manifest OK[/green]")


@sig_app.command("manifest-build")
def sig_manifest_build(
    pack_dir: Path = typer.Argument(..., help="Community pack directory"),
    version: str = typer.Option(..., "--version", help="pack_version tag, e.g. 2026.2"),
) -> None:
    """Maintainers: regenerate manifest.json (sha256 of every YAML file)."""
    from qshield.signatures import updater

    try:
        manifest = updater.build_manifest(pack_dir, version)
    except updater.UpdateError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]Wrote {pack_dir / 'manifest.json'} "
                  f"({len(manifest['files'])} files, pack {version})[/green]")


@runtime_app.command("proxy")
def runtime_proxy(
    upstream: str = typer.Option(..., "--upstream", help="Upstream cloud endpoint, e.g. https://api.quantum.ibm.com"),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (0.0.0.0 exposes the proxy to the network)"),
    port: int = typer.Option(8080, "--port"),
    policy: str = typer.Option("observe", "--policy", help="observe (forward+alert) | enforce (403 on violation)"),
    min_severity: str = typer.Option("high", "--min-severity", help="enforce: block threshold for static findings"),
    failure_mode: str | None = typer.Option(None, "--failure-mode", help="open|closed when a circuit cannot be checked (defaults: observe=open, enforce=closed)"),
    policy_version: str = typer.Option("local-unversioned", "--policy-version", help="identifier recorded with gate decisions"),
    tls_cert: Path | None = typer.Option(None, "--tls-cert", help="TLS server certificate PEM"),
    tls_key: Path | None = typer.Option(None, "--tls-key", help="TLS server private key PEM"),
    client_ca: Path | None = typer.Option(None, "--client-ca", help="CA PEM; require verified client certificates (mTLS)"),
    tokens_file: Path | None = typer.Option(None, "--tokens-file", help="0600 JSON file containing scoped bearer tokens"),
    trusted_front_proxy: bool = typer.Option(False, "--trusted-front-proxy", help="explicitly delegate TLS/auth to a trusted front proxy"),
    max_workers: int = typer.Option(32, "--max-workers", min=1, max=1024, help="maximum concurrent proxy handlers"),
    request_queue_size: int = typer.Option(128, "--request-queue-size", min=1, max=65535, help="bounded pending connection backlog"),
    alert_min_severity: str = typer.Option("medium", "--alert-min-severity", help="minimum severity routed to alert sinks"),
    alert_file: Path | None = typer.Option(None, "--alert-file", help="JSON-lines alert log (default: stderr)"),
    audit_chain: Path | None = typer.Option(None, "--audit-chain", help="append events to a local tamper-evident hash-chain JSONL log"),
    webhook: str | None = typer.Option(None, "--webhook", help="also POST alerts to this URL"),
    no_validate: bool = typer.Option(False, "--no-validate", help="disable counts-vs-ideal result validation"),
    no_static: bool = typer.Option(False, "--no-static", help="disable static scan in-flight (hash+commitment still run)"),
) -> None:
    """Run the QSHIELD interceptor proxy in front of a quantum cloud endpoint."""
    from qshield.runtime.proxy import ProxyConfig, QShieldProxy, build_alert_router, load_bearer_tokens

    if policy not in ("observe", "enforce"):
        console.print("[red]--policy must be 'observe' or 'enforce'[/red]")
        raise typer.Exit(code=2)
    try:
        auth_tokens = load_bearer_tokens(tokens_file) if tokens_file else {}
        config = ProxyConfig(
            upstream=upstream, policy=policy, min_severity=min_severity,
            failure_mode=failure_mode, policy_version=policy_version,
            auth_tokens=auth_tokens,
            max_workers=max_workers, request_queue_size=request_queue_size,
            alert_min_severity=alert_min_severity,
            validate_results=not no_validate, run_static=not no_static,
        )
        proxy = QShieldProxy(
            config, host=host, port=port,
            alert_router=build_alert_router(alert_file, webhook, alert_min_severity, audit_chain=audit_chain),
            tls_certfile=tls_cert, tls_keyfile=tls_key, client_ca_file=client_ca,
            trusted_front_proxy=trusted_front_proxy,
        )
    except (OSError, ValueError, TypeError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    scheme = "https" if proxy.tls_enabled else "http"
    console.print(f"[green]qshield runtime proxy listening on {scheme}://{host}:{proxy.port}[/green]")
    console.print(f"  upstream: {upstream}")
    console.print(f"  policy:   {policy}   (block ≥ {min_severity}, alert ≥ {alert_min_severity})")
    console.print(f"  failure:  {config.failure_mode}   (policy version: {config.policy_version})")
    console.print(f"  auth:     {'scoped bearer tokens' if config.auth_tokens else ('mTLS' if proxy.client_auth_enabled else ('trusted front proxy' if trusted_front_proxy else 'loopback only'))}")
    console.print(f"  capacity: {max_workers} workers, queue {request_queue_size}")
    console.print(
        f"  alerts:   {alert_file or 'stderr'}"
        + (f" + {webhook}" if webhook else "")
        + (f" + hash-chain {audit_chain}" if audit_chain else "")
    )
    console.print("  press Ctrl-C to stop")
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[yellow]stopping…[/yellow]")
    finally:
        proxy.stop()
    console.print(f"stats: {proxy.stats_snapshot()}")


@runtime_app.command("audit-verify")
def runtime_audit_verify(
    path: Path = typer.Argument(..., exists=True, help="Hash-chained JSONL audit log"),
    expected_head: str | None = typer.Option(None, "--expected-head", help="externally stored SHA-256 head anchor"),
) -> None:
    """Verify audit-log sequence, record hashes, and chain links."""
    from qshield.runtime.alerting import AuditChainError, verify_audit_chain

    try:
        result = verify_audit_chain(path, expected_head=expected_head)
    except AuditChainError as exc:
        console.print(f"[red]Audit chain invalid: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]Audit chain OK: {result['entries']} entries[/green]")
    console.print(f"  head: {result['head_hash']}")
    if expected_head is None:
        console.print("[dim]Tip: pass --expected-head from an independently retained chain head for full verification.[/dim]")


def _load_result_counts(path: Path, *, max_bytes: int = 1_048_576) -> dict[str, int]:
    import json

    with path.open("rb") as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"counts file exceeds {max_bytes} bytes")

    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    counts = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicates)
    if not isinstance(counts, dict) or not counts:
        raise ValueError("counts JSON must be a non-empty object")
    if any(not isinstance(key, str) or not key or len(key) > 256 for key in counts):
        raise ValueError("counts keys must be non-empty strings of at most 256 characters")
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise ValueError("each count must be a non-negative integer (booleans are not counts)")
    if sum(counts.values()) > 2**63 - 1:
        raise ValueError("total shot count exceeds the supported 64-bit range")
    return counts


@runtime_app.command("validate-results")
def runtime_validate_results(
    circuit: Path = typer.Argument(..., exists=True, dir_okay=False, help="OpenQASM circuit with measurement declarations"),
    counts_file: Path = typer.Argument(..., exists=True, dir_okay=False, help="JSON object mapping measured bitstrings to non-negative counts"),
    output_json: bool = typer.Option(False, "--json", help="Emit a machine-readable verdict"),
    max_qubits: int = typer.Option(12, "--max-qubits", min=1, max=12, help="Maximum qubits for exact ideal simulation (hard cap 12)"),
    significance: float = typer.Option(0.01, "--significance", min=0.000001, max=0.5, help="Family-wise Monte Carlo significance level"),
    replicates: int = typer.Option(9999, "--replicates", min=999, max=100000, help="Monte Carlo null samples; minimum 999"),
    seed: int | None = typer.Option(None, "--seed", min=0, max=2**64 - 1, help="Reproducibility seed; random by default"),
) -> None:
    """Compare supplied result counts to an exact ideal simulator distribution.

    A mismatch may be caused by ordinary hardware noise or mapping differences;
    this check is not an attack detector or proof of execution integrity.
    """
    import json

    from qshield.core.parsers.qasm_parser import parse_qasm
    from qshield.runtime.validation import validate_counts

    try:
        counts = _load_result_counts(counts_file)
        ir = parse_qasm(circuit.read_text(encoding="utf-8"), name=circuit.name)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        console.print(f"[red]Could not load circuit/counts input: {exc}[/red]")
        raise typer.Exit(code=2) from exc

    verdict = validate_counts(
        ir, counts, max_qubits=max_qubits, significance=significance,
        monte_carlo_replicates=replicates, seed=seed,
    )
    payload = {
        "verdict": verdict.status,
        "shots": verdict.shots,
        "bit_order": verdict.bit_order,
        "chi2": verdict.chi2,
        "p_value": verdict.p_value,
        "reason": verdict.reason,
        "details": verdict.details,
        "limitations": [
            "The reference is an ideal exact simulator, not a calibrated noise model.",
            "A mismatch may reflect ordinary device noise, measurement mapping, or drift; it is not proof of an attack.",
            "A match does not prove the provider executed this circuit or rule out a compromised backend.",
        ],
    }
    if output_json:
        typer.echo(json.dumps(payload, ensure_ascii=False, sort_keys=True, allow_nan=False))
    else:
        console.print(f"Ideal-simulator comparison: {verdict.status.upper()}")
        console.print(f"Shots: {verdict.shots}; bit order: {verdict.bit_order or 'unavailable'}")
        console.print(verdict.reason)
        console.print("[dim]A mismatch is not proof of an attack; a match is not execution attestation.[/dim]")

    raise typer.Exit(code={"match": 0, "mismatch": 1, "unavailable": 2}[verdict.status])


@runtime_app.command("check")
def runtime_check(
    circuit: Path = typer.Argument(..., help="QASM circuit file to inspect"),
    expected_hash: str | None = typer.Option(None, "--expected-hash", help="declared sha256 commitment"),
    min_severity: str = typer.Option("high", "--min-severity"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """One-shot in-transit integrity check for a circuit file."""
    import json as _json

    from qshield.core.parsers.qasm_parser import parse_qasm
    from qshield.runtime.integrity import inspect_circuit

    try:
        ir = parse_qasm(circuit.read_text(encoding="utf-8"), name=circuit.name)
    except Exception as exc:
        console.print(f"[red]could not parse {circuit}: {exc}[/red]")
        raise typer.Exit(code=2) from exc
    report = inspect_circuit(ir, expected_hash=expected_hash)
    blocking = report.findings_at_least(min_severity)
    commitment_bad = report.commitment.ok is False
    if json_out:
        console.print(_json.dumps({
            "circuit_hash": report.circuit_hash,
            "commitment": report.commitment.status,
            "max_severity": report.max_severity,
            "findings": [{"threat_type": f.threat_type, "severity": f.severity,
                          "title": f.title, "confidence": f.confidence} for f in report.findings],
            "verdict": "fail" if (blocking or commitment_bad) else "pass",
        }, indent=2))
    else:
        console.print(f"circuit hash: {report.circuit_hash}")
        console.print(f"commitment:   {report.commitment.status}")
        if report.findings:
            for finding in report.findings:
                console.print(f"  [{finding.severity}] {finding.threat_type} {finding.title}")
        else:
            console.print("  no static findings")
        console.print("verdict:      [red]FAIL[/red]" if (blocking or commitment_bad) else "verdict:      [green]PASS[/green]")
    if blocking or commitment_bad:
        raise typer.Exit(code=1)


@app.command()
def ui(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (loopback by default)"),
    port: int = typer.Option(8765, "--port", "-p", help="Port to bind"),
    allow_remote: bool = typer.Option(
        False,
        "--allow-remote",
        help="Confirm a non-loopback bind; pair it with an authenticated TLS proxy",
    ),
) -> None:
    """Launch the QSHIELD Workbench — local by default, no-hardware web UI."""
    from qshield.ui import run_workbench

    try:
        run_workbench(host=host, port=port, allow_remote=allow_remote)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="--allow-remote") from exc


@app.command(name="audit-qubo")
def audit_qubo(
    path: Path = typer.Argument(..., help="QUBO or Ising model file (.qubo/.json)", exists=True),
    hardware_variables: int | None = typer.Option(
        None, "--hardware-variables", help="Variable budget of the target annealer"
    ),
    expected_digest: str | None = typer.Option(
        None, "--expected-digest", help="Digest committed before submission"
    ),
    output_format: str = typer.Option("text", "--format", "-f", help="text|json"),
    fail_on: str = typer.Option("high", "--fail-on", help="critical|high|medium|low|info|never"),
) -> None:
    """Audit a QUBO/Ising model before submitting it to an annealer."""
    import json as _json

    from qshield.qubo import analyse_qubo, parse_qubo

    try:
        model = parse_qubo(path)
    except (ValueError, FileNotFoundError) as exc:
        console.print(f"[red]Could not parse model: {exc}[/red]")
        raise typer.Exit(code=2) from exc

    report = analyse_qubo(model, hardware_variables=hardware_variables, expected_digest=expected_digest)
    payload = report.to_dict()

    if output_format == "json":
        console.print_json(_json.dumps(payload))
    else:
        console.print()
        console.rule("[bold]QSHIELD model audit[/bold]")
        console.print(
            f"Model: [bold]{report.stats['num_variables']}[/bold] variables · "
            f"{report.stats['num_couplings']} couplings · density {report.stats['density']}"
        )
        console.print(f"Digest: [bold]{report.digest}[/bold]")
        chain = report.stats.get("chain_strength") or {}
        if chain.get("available") and chain.get("recommended_chain_strength") is not None:
            console.print(f"Suggested chain strength: {chain['recommended_chain_strength']}")
        if report.findings:
            for finding in report.findings:
                console.print(f"  [bold]{finding.severity.upper()}[/bold] {finding.title} — {finding.detail}")
        else:
            console.print("[green]No model-level issues found[/green]")

    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "never": 4}
    if fail_on not in order:
        console.print(f"[red]Unknown --fail-on level: {fail_on}[/red]")
        raise typer.Exit(code=2)
    if fail_on != "never" and report.max_severity is not None:
        raise typer.Exit(code=1 if order[report.max_severity] >= order[fail_on] else 0)


@app.command()
def contextuality(
    output_format: str = typer.Option("text", "--format", "-f", help="text|json"),
) -> None:
    """Verify quantum contextuality (magic square + CHSH)."""
    import json as _json

    from qshield.contextuality import verify_contextuality

    report = verify_contextuality()
    if output_format == "json":
        console.print_json(_json.dumps(report.to_dict()))
        return

    magic = report.magic_square
    chsh = report.chsh
    console.print()
    console.rule("[bold]QSHIELD contextuality verification[/bold]")
    console.print(
        f"Magic square: [bold]{magic['win_rate']:.4f}[/bold] "
        f"({magic['wins']}/{magic['rounds']}) vs classical ceiling "
        f"{magic['classical_bound']:.4f}"
    )
    console.print(
        f"CHSH:         S = [bold]{chsh['s_value']:.4f}[/bold] vs classical bound "
        f"{chsh['classical_bound']:.1f} (quantum limit {chsh['quantum_limit']:.4f})"
    )
    verdict_style = "green" if report.contextual else "yellow"
    console.print(f"Verdict:      [{verdict_style}]{report.verdict}[/{verdict_style}]")
    console.print("[dim]Simulator evidence for the modelled circuit, not a hardware device.[/dim]")


@app.command()
def benchmark(
    threshold: str = typer.Option("medium", "--threshold", help="info|low|medium|high|critical — flagging threshold"),
    sample: int | None = typer.Option(None, "--sample", help="Score only the first N fixtures per split"),
    output_format: str = typer.Option("text", "--format", "-f", help="text|json"),
) -> None:
    """Score the bundled corpus with the open benchmark protocol."""
    import json as _json

    from qshield.benchmark import run_benchmark

    try:
        result = run_benchmark(sample=sample, threshold=threshold)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="--threshold") from exc

    if output_format == "json":
        console.print_json(_json.dumps(result))
        return

    metrics = result["metrics"]
    counts = metrics["counts"]
    console.print()
    console.rule("[bold]QSHIELD open benchmark[/bold]")
    console.print(
        f"Corpus [bold]{result['corpus_version']}[/bold] · "
        f"{counts['clean']} clean + {counts['malicious']} malicious · "
        f"threshold [bold]{metrics['threshold']}[/bold]"
    )
    console.print(
        f"TPR [bold]{metrics['tpr']:.4f}[/bold] ({counts['true_positives']}/{counts['malicious']})  |  "
        f"FPR [bold]{metrics['fpr']:.4f}[/bold] ({counts['false_positives']}/{counts['clean']})  |  "
        f"precision {metrics['precision']:.4f}  |  recall {metrics['recall']:.4f}"
    )
    table = Table(show_header=True, header_style="bold")
    table.add_column("Family", width=7)
    table.add_column("Detected", justify="right", width=9)
    table.add_column("Recall", justify="right", width=7)
    table.add_column("Description", overflow="fold")
    for family, row in metrics["by_family"].items():
        table.add_row(family, f"{row['detected']}/{row['circuits']}", f"{row['recall']:.4f}", row["description"])
    console.print(table)
    if result["misses"]:
        names = ", ".join(row["name"] for row in result["misses"][:8])
        console.print(f"[dim]Reported misses ({len(result['misses'])}): {names}[/dim]")
    console.print("[dim]Fixture-corpus measurement on the bundled corpus. See benchmarks/benchmark-v1.md.[/dim]")


@app.command()
def version() -> None:
    """Print the QSHIELD version."""
    console.print(f"qshield {__version__}")


if __name__ == "__main__":
    app()
