"""Thin Typer + Rich CLI adapter delegating all operations to QShieldClient."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Literal, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from qshield_pqc import (
    DISCLAIMER,
    EXIT_CONFIG_ERROR,
    EXIT_GATE_FAIL,
    EXIT_OK,
    EXIT_PROFILE_MISMATCH,
    EXIT_RUNTIME_ERROR,
    ConfigurationError,
    ProfileMismatchError,
    QShieldClient,
    ScanOptions,
    SizeBudgets,
    __version__,
)

app = typer.Typer(
    name="qshield-pqc",
    help=f"QShield-PQC cryptographic implementation-assurance CLI.\n\n{DISCLAIMER}",
    add_completion=False,
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)


def _client() -> QShieldClient:
    return QShieldClient()


def _parse_iso_date(val: str | None) -> date | None:
    if not val:
        return None
    try:
        return date.fromisoformat(val)
    except ValueError as exc:
        err_console.print(f"[red]Invalid --as-of date '{val}': expected YYYY-MM-DD.[/red]")
        raise typer.Exit(code=EXIT_CONFIG_ERROR) from exc


@app.command("scan")
def cmd_scan(
    path: Path = typer.Argument(Path("."), help="Target repository directory or file."),
    profile: str = typer.Option("ir8547", "--profile", "-p", help="Built-in policy: ir8547 | eo14412-hva | cnsa2"),
    policy: Optional[Path] = typer.Option(None, "--policy", help="Custom policy YAML path (overrides --profile)."),
    tier: Literal["baseline", "strict"] = typer.Option("baseline", "--tier", help="Severity tier: baseline | strict."),
    as_of: Optional[str] = typer.Option(None, "--as-of", help="Evaluation date YYYY-MM-DD (default: today UTC)."),
    env: Literal["production", "development", "test"] = typer.Option("production", "--env", help="Default environment tag."),
    no_auto_env: bool = typer.Option(False, "--no-auto-env", help="Disable path-based test environment detection."),
    fail_on: Literal["error", "warning", "note", "none"] = typer.Option("error", "--fail-on", help="Fail CI gate on severity >= level."),
    cbom_out: Optional[Path] = typer.Option(None, "--cbom-out", help="Write CycloneDX 1.6 CBOM JSON."),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif-out", help="Write SARIF 2.1.0 JSON."),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Write normalized JSON summary + findings."),
    diff_base: Optional[str] = typer.Option(None, "--diff-base", help="Scan only files changed vs git ref."),
    exclude: list[str] = typer.Option([], "--exclude", help="Glob pattern to exclude (repeatable)."),
    max_file_bytes: int = typer.Option(2_097_152, "--max-file-bytes", help="Skip files larger than N bytes."),
    max_sig_bytes: Optional[int] = typer.Option(None, "--max-sig-bytes", help="Signature byte budget (QS-PQC-040)."),
    max_pk_bytes: Optional[int] = typer.Option(None, "--max-pk-bytes", help="Public-key byte budget (QS-PQC-040)."),
    max_ct_bytes: Optional[int] = typer.Option(None, "--max-ct-bytes", help="Ciphertext byte budget (QS-PQC-040)."),
    enable_asm_check: bool = typer.Option(False, "--enable-asm-check", help="Opt in to compile+objdump check for experimental QS-PQC-011."),
    advisories: Optional[Path] = typer.Option(None, "--advisories", help="Custom advisories.yaml path."),
    deterministic: bool = typer.Option(False, "--deterministic", help="Deterministic UUID/timestamp/ordering for reproducible CBOMs."),
    validate_schema: bool = typer.Option(True, "--validate-schema/--no-validate-schema", help="Validate emitted CBOM & SARIF schemas."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Minimal output."),
) -> None:
    """Scan a repository for cryptographic assets, PQC flaws, and transition compliance."""
    eval_date = _parse_iso_date(as_of)
    options = ScanOptions(
        profile=profile,
        policy_path=policy,
        tier=tier,
        as_of=eval_date,
        default_env=env,
        auto_env=not no_auto_env,
        fail_on=fail_on,
        diff_base=diff_base,
        excludes=exclude,
        max_file_bytes=max_file_bytes,
        budgets=SizeBudgets(
            max_sig_bytes=max_sig_bytes,
            max_pk_bytes=max_pk_bytes,
            max_ct_bytes=max_ct_bytes,
        ),
        enable_asm_check=enable_asm_check,
        advisories_path=advisories,
        deterministic=deterministic,
        emit_cbom=cbom_out is not None or validate_schema,
        emit_sarif=sarif_out is not None or validate_schema,
        validate_schema=validate_schema,
    )
    try:
        report = _client().scan(path, options)
    except ConfigurationError as exc:
        err_console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=EXIT_CONFIG_ERROR) from exc
    except Exception as exc:
        err_console.print(f"[red]Runtime error:[/red] {exc}")
        raise typer.Exit(code=EXIT_RUNTIME_ERROR) from exc

    if cbom_out is not None and report.cbom is not None:
        cbom_out.parent.mkdir(parents=True, exist_ok=True)
        cbom_out.write_text(json.dumps(report.cbom, indent=2) + "\n", encoding="utf-8")
    if sarif_out is not None and report.sarif is not None:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(json.dumps(report.sarif, indent=2) + "\n", encoding="utf-8")
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = report.model_dump(mode="json", exclude={"cbom", "sarif"})
        json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    s = report.summary
    if not quiet:
        console.print(f"[bold cyan]QShield-PQC v{__version__}[/bold cyan] · [dim]{DISCLAIMER}[/dim]")
        console.print(
            f"Target: [bold]{s.target}[/bold] | Profile: [bold]{s.profile}[/bold] ({s.tier}) | "
            f"As-Of: [bold]{s.as_of}[/bold] | Signing Profile: {s.signing_profile}"
        )
        console.print(
            f"Files scanned: {s.files_scanned} (skipped: {s.files_skipped}) | "
            f"Assets: {s.assets_detected} ({s.unique_algorithms} unique) | "
            f"Deps: {s.dependencies_resolved}"
        )
        if report.findings:
            tbl = Table(title=f"Findings ({s.total_findings})", show_lines=False, expand=True)
            tbl.add_column("Level", style="bold", no_wrap=True)
            tbl.add_column("Rule", no_wrap=True)
            tbl.add_column("Env", no_wrap=True)
            tbl.add_column("Location", no_wrap=True)
            tbl.add_column("Message", ratio=1)
            color_map = {"error": "red", "warning": "yellow", "note": "cyan"}
            for f in report.findings:
                loc = f.locations[0]
                col = color_map.get(f.level, "white")
                tbl.add_row(
                    f"[{col}]{f.level.upper()}[/{col}]",
                    f.rule_id,
                    f.environment,
                    f"{loc.file}:{loc.start_line}",
                    escape(f.message),
                )
            console.print(tbl)
        else:
            console.print("[green]No cryptographic findings reported.[/green]")

        if cbom_out:
            console.print(f"CBOM written → [bold]{cbom_out}[/bold] (CycloneDX 1.6 schema validated)")
        if sarif_out:
            console.print(f"SARIF written → [bold]{sarif_out}[/bold]")
        if json_out:
            console.print(f"JSON summary written → [bold]{json_out}[/bold]")

    status_label = "[bold green]PASS[/bold green]" if s.gate_passed else "[bold red]FAIL[/bold red]"
    console.print(
        f"Gate ({s.fail_on}): {status_label} — "
        f"gated errors={s.gated_errors}, warnings={s.gated_warnings}, notes={s.gated_notes}"
    )
    raise typer.Exit(code=EXIT_OK if s.gate_passed else EXIT_GATE_FAIL)


@app.command("keygen")
def cmd_keygen(
    out_dir: Path = typer.Option(..., "--out-dir", "-o", help="Directory to write keypair & root attestation."),
    profile: Literal["nist-baseline", "cnsa2"] = typer.Option("nist-baseline", "--profile", "-p", help="Signing profile."),
    valid_days: int = typer.Option(365, "--valid-days", help="Working-key attestation validity days."),
    key_id: Optional[str] = typer.Option(None, "--key-id", help="Optional explicit working key ID."),
) -> None:
    """Generate offline SLH-DSA root + CI ML-DSA working keys + root attestation."""
    info = _client().keygen(out_dir, profile=profile, valid_days=valid_days, key_id=key_id)
    console.print(f"[green]Generated PQ provenance bundle[/green] (profile=[bold]{info.profile}[/bold])")
    console.print(f"  Offline root : {info.root_algorithm} ({info.root_key_id})")
    console.print(f"  Working key  : {info.working_algorithm} ({info.working_key_id})")
    console.print(f"  Directory    : {info.out_dir}")
    console.print("[yellow]Warning:[/yellow] Private keys written with mode 0600. Keep root.priv.json offline; never commit secrets.")


@app.command("sign")
def cmd_sign(
    cbom_path: Path = typer.Argument(..., help="CycloneDX 1.6 CBOM JSON to sign."),
    key: Path = typer.Option(..., "--key", "-k", help="Path to working.priv.json."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Output DSSE envelope JSON path."),
    profile: Optional[Literal["nist-baseline", "cnsa2"]] = typer.Option(None, "--profile", "-p", help="Expected signing profile."),
    policy_id: str = typer.Option("ir8547", "--policy-id", help="Policy ID recorded in provenance."),
    policy_version: str = typer.Option("1.0.0", "--policy-version", help="Policy version recorded in provenance."),
    as_of: Optional[str] = typer.Option(None, "--as-of", help="Evaluation date YYYY-MM-DD."),
    chain: Optional[Path] = typer.Option(None, "--chain", help="Optional snapshot chain .jsonl file to append."),
    attestation: Optional[Path] = typer.Option(None, "--attestation", help="Optional working-key.attestation.json to bind."),
) -> None:
    """Sign a CycloneDX 1.6 CBOM into a DSSE envelope using ML-DSA-44 or ML-DSA-87."""
    _parse_iso_date(as_of)
    try:
        res = _client().sign(
            cbom_path,
            key,
            out,
            profile=profile,
            policy_id=policy_id,
            policy_version=policy_version,
            as_of=as_of,
            chain_path=chain,
            attestation_path=attestation,
        )
    except ConfigurationError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=EXIT_CONFIG_ERROR) from exc
    except ProfileMismatchError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=EXIT_PROFILE_MISMATCH) from exc
    except Exception as exc:
        err_console.print(f"[red]Signing failed:[/red] {exc}")
        raise typer.Exit(code=EXIT_RUNTIME_ERROR) from exc

    console.print(
        f"[green]Signed CBOM[/green] → [bold]{res.envelope_path}[/bold] "
        f"({res.algorithm}, profile={res.signing_profile}, sha256={res.cbom_sha256[:16]}…)"
    )
    if res.chain_seq is not None:
        console.print(f"Appended snapshot chain entry seq={res.chain_seq} → [bold]{chain}[/bold]")


@app.command("verify")
def cmd_verify(
    envelope_path: Path = typer.Argument(..., help="DSSE envelope JSON file."),
    key: Path = typer.Option(..., "--key", "-k", help="Working public key (working.pub.json)."),
    profile: Optional[Literal["nist-baseline", "cnsa2"]] = typer.Option(None, "--profile", "-p", help="Require signing profile (mismatch exits 2)."),
    cbom: Optional[Path] = typer.Option(None, "--cbom", help="Optional raw CBOM JSON to check byte match."),
    root_key: Optional[Path] = typer.Option(None, "--root-key", help="Optional offline SLH-DSA root.pub.json."),
    attestation: Optional[Path] = typer.Option(None, "--attestation", help="Working-key root attestation JSON."),
    chain: Optional[Path] = typer.Option(None, "--chain", help="Optional snapshot chain .jsonl to validate."),
    json_output: bool = typer.Option(False, "--json", help="Print machine-readable JSON output."),
) -> None:
    """Verify a PQ-signed DSSE CBOM envelope, root attestation, and snapshot chain."""
    try:
        res = _client().verify(
            envelope_path,
            key,
            required_profile=profile,
            cbom_path=cbom,
            root_public_key_path=root_key,
            attestation_path=attestation,
            chain_path=chain,
        )
    except ConfigurationError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=EXIT_CONFIG_ERROR) from exc

    if json_output:
        typer.echo(json.dumps(res.model_dump(mode="json"), indent=2))
    else:
        style = "green" if res.valid else "red"
        console.print(f"[{style}][{res.status}][/{style}] {res.message}")
        if res.valid and res.details.get("root_attested"):
            console.print("  Offline SLH-DSA root attestation: [green]VERIFIED[/green]")
        if res.valid and res.details.get("chain_seq"):
            console.print(
                f"  Snapshot chain: [green]VERIFIED[/green] "
                f"(seq {res.details['chain_seq']} of {res.details['chain_length']})"
            )
    raise typer.Exit(code=res.exit_code)


@app.command("corpus")
def cmd_corpus(
    manifest: Path = typer.Option(..., "--manifest", help="Path to labelled corpus manifest.yaml."),
    min_recall: Optional[float] = typer.Option(None, "--min-recall", help="Override minimum recall threshold."),
    max_fp_rate: Optional[float] = typer.Option(None, "--max-fp-rate", help="Override maximum FP rate threshold."),
    enable_asm_check: bool = typer.Option(False, "--enable-asm-check", help="Run live compile+objdump for QS-PQC-011 units."),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Write benchmark metrics JSON."),
) -> None:
    """Evaluate detectors against an external labelled benchmark corpus manifest."""
    try:
        ev = _client().evaluate_corpus(
            manifest,
            min_recall=min_recall,
            max_fp_rate=max_fp_rate,
            enable_asm_check=enable_asm_check,
        )
    except ConfigurationError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=EXIT_CONFIG_ERROR) from exc

    if json_out:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = ev.raw or ev.model_dump(mode="json")
        json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    tbl = Table(title=f"QShield-PQC Corpus Gate ({ev.total_units} units: {ev.vulnerable_units} vuln / {ev.clean_units} clean)")
    tbl.add_column("Rule", style="bold")
    tbl.add_column("TP", justify="right")
    tbl.add_column("FP", justify="right")
    tbl.add_column("TN", justify="right")
    tbl.add_column("FN", justify="right")
    tbl.add_column("Recall", justify="right")
    tbl.add_column("Precision", justify="right")
    tbl.add_column("FP Rate", justify="right")
    tbl.add_column("Status")

    for rid in sorted(ev.metrics.keys()):
        m = ev.metrics[rid]
        tag = f"{rid}*" if m.experimental else rid
        st = "[green]PASS[/green]" if m.passed else "[red]FAIL[/red]"
        tbl.add_row(
            tag,
            str(m.tp),
            str(m.fp),
            str(m.tn),
            str(m.fn),
            f"{m.recall * 100:.1f}%",
            f"{m.precision * 100:.1f}%",
            f"{m.fp_rate * 100:.1f}%",
            st,
        )
    console.print(tbl)
    console.print("[dim]* experimental rule[/dim]")
    raise typer.Exit(code=EXIT_OK if ev.passed else EXIT_GATE_FAIL)


@app.command("validate-cbom")
def cmd_validate_cbom(
    cbom_path: Path = typer.Argument(..., help="CBOM JSON file to validate against CycloneDX 1.6."),
) -> None:
    """Validate a CBOM JSON file strictly against the bundled CycloneDX 1.6 JSON Schema."""
    try:
        errors = _client().validate_cbom(cbom_path)
    except ConfigurationError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=EXIT_CONFIG_ERROR) from exc

    if errors:
        err_console.print(f"[red]INVALID CycloneDX 1.6 CBOM ({len(errors)} error(s)):[/red]")
        for e in errors[:20]:
            err_console.print(f"  - {e}")
        raise typer.Exit(code=EXIT_GATE_FAIL)
    console.print(f"[green]VALID CycloneDX 1.6 CBOM:[/green] {cbom_path}")
    raise typer.Exit(code=EXIT_OK)


@app.command("rules")
def cmd_rules(json_output: bool = typer.Option(False, "--json", help="Emit JSON list.")) -> None:
    """List the built-in QShield-PQC rule catalog."""
    rules = _client().list_rules()
    if json_output:
        typer.echo(json.dumps([r.model_dump(mode="json") for r in rules], indent=2))
        return
    tbl = Table(title="QShield-PQC Rule Catalog (Apache-2.0)")
    tbl.add_column("ID", style="bold")
    tbl.add_column("CWE")
    tbl.add_column("Baseline")
    tbl.add_column("Strict")
    tbl.add_column("Title")
    for r in rules:
        suffix = " [dim](experimental)[/dim]" if (r.experimental and "(experimental)" not in r.title) else ""
        tbl.add_row(r.id, r.cwe or "—", r.baseline, r.strict, r.title + suffix)
    console.print(tbl)


@app.command("policies")
def cmd_policies(json_output: bool = typer.Option(False, "--json", help="Emit JSON list.")) -> None:
    """List bundled compliance policy profiles."""
    client = _client()
    pols = client.list_policies()
    if json_output:
        typer.echo(json.dumps([p.model_dump(mode="json") for p in pols], indent=2))
        return
    tbl = Table(title="Bundled Policy Profiles")
    tbl.add_column("ID", style="bold")
    tbl.add_column("Version")
    tbl.add_column("Signing Profile")
    tbl.add_column("Working / Root Alg")
    tbl.add_column("Name")
    for p in pols:
        wa, ra = client.profile_algorithms(p.signing_profile)
        tbl.add_row(p.id, p.version, p.signing_profile, f"{wa} / {ra}", p.name)
    console.print(tbl)


@app.command("version")
def cmd_version() -> None:
    """Print QShield-PQC version and disclaimer."""
    console.print(f"qshield-pqc {__version__} (CycloneDX 1.6 / SARIF 2.1.0 / DSSE v1.0)")
    console.print(DISCLAIMER)


if __name__ == "__main__":
    app()
