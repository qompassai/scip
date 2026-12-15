//! scip-fresh — the freshness CLI for the scip index store
//! (Phase B, 2026-12-15). The command surface over
//! `scip_core::fresh`: generate-if-stale (`ensure`), tree-hash
//! freshness (`status`), hook management (`install-hooks` /
//! `uninstall-hooks`), the reconcile `sweep`, and the indexer
//! registry view (`indexers`). The ripgrep census layer
//! (2026-12-15) adds `census` (compute-or-refresh one repo's
//! textual census; `ensure` and `sweep` also ride it) and
//! `census-diff` (the longitudinal diff of two generations).
//! The tree-sitter structural layer (2026-12-15) adds
//! `ts-census` (compute-or-refresh one repo's structural
//! census) and `ts-census-diff` (its longitudinal diff).
//! The fidelity follow-ups (2026-12-15) add `backfill`:
//! supply the indexer sections an existing store entry lacks
//! (an indexer adopted after the entry was generated), in
//! place, with the event recorded in the entry's manifest.
//!
//! Built for hooks and timers as much as humans: every command
//! prints one JSON document, `ensure` is fast to no-op, defers
//! (with a pending marker) rather than contend with the heavy
//! broker, and a failing run reports `failed` as data — the
//! git hooks that call it detach and ignore its exit code, so
//! a freshness failure can never fail a git operation.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use scip_core::census::{
    CensusManifest, bloch_census_record, diff_census, ensure_census, read_census,
};
use scip_core::fresh::{
    EnsureOpts, IndexerRegistry, StoreManifest, Via, backfill, bloch_record, ensure,
    freshness_status, install_hooks, repo_identity, store_root, sweep, uninstall_hooks,
};
use scip_core::tscensus::{
    TsCensusManifest, bloch_ts_census_record, diff_ts_census, ensure_ts_census, read_ts_census,
};
use serde_json::{Value, json};

struct Args {
    command: String,
    repo: PathBuf,
    root: Option<PathBuf>,
    via: Via,
    force: bool,
    deadline_secs: u64,
    bin: PathBuf,
    no_bloch: bool,
    from_tree: Option<String>,
    to_tree: Option<String>,
    from_file: Option<PathBuf>,
    to_file: Option<PathBuf>,
    tree: Option<String>,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut args = Args {
        command: String::new(),
        repo: PathBuf::from("."),
        root: None,
        via: Via::Manual,
        force: false,
        deadline_secs: scip_core::INDEXER_DEADLINE_SECS_DEFAULT,
        bin: PathBuf::from("/opt/scip/bin/scip-fresh"),
        no_bloch: false,
        from_tree: None,
        to_tree: None,
        from_file: None,
        to_file: None,
        tree: None,
    };
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--repo" => {
                args.repo = PathBuf::from(iter.next().ok_or("--repo needs a value")?);
            }
            "--store-root" => {
                args.root = Some(PathBuf::from(
                    iter.next().ok_or("--store-root needs a value")?,
                ));
            }
            "--via" => {
                args.via = match iter.next().map(String::as_str) {
                    Some("hook") => Via::Hook,
                    Some("sweep") => Via::Sweep,
                    Some("manual") => Via::Manual,
                    _ => return Err("--via must be hook|sweep|manual".to_string()),
                };
            }
            "--deadline-secs" => {
                args.deadline_secs = iter
                    .next()
                    .and_then(|value| value.parse().ok())
                    .ok_or("--deadline-secs needs a number")?;
            }
            "--bin" => {
                args.bin = PathBuf::from(iter.next().ok_or("--bin needs a value")?);
            }
            "--force" => args.force = true,
            "--no-bloch" => args.no_bloch = true,
            "--from" => {
                args.from_tree = Some(iter.next().ok_or("--from needs a tree hash")?.clone());
            }
            "--to" => {
                args.to_tree = Some(iter.next().ok_or("--to needs a tree hash")?.clone());
            }
            "--from-file" => {
                args.from_file = Some(PathBuf::from(
                    iter.next().ok_or("--from-file needs a path")?,
                ));
            }
            "--to-file" => {
                args.to_file = Some(PathBuf::from(iter.next().ok_or("--to-file needs a path")?));
            }
            "--tree" => {
                args.tree = Some(iter.next().ok_or("--tree needs a tree hash")?.clone());
            }
            "-h" | "--help" => return Err(usage()),
            other if other.starts_with('-') => {
                return Err(format!("unknown flag {other}\n{}", usage()));
            }
            other => {
                if args.command.is_empty() {
                    args.command = other.to_string();
                } else {
                    return Err(format!("unexpected argument {other}\n{}", usage()));
                }
            }
        }
    }
    if args.command.is_empty() {
        return Err(usage());
    }
    Ok(args)
}

fn usage() -> String {
    "usage: scip-fresh <ensure|status|sweep|install-hooks|uninstall-hooks|indexers|census|census-diff|ts-census|ts-census-diff|backfill> \
     [--repo PATH] [--store-root PATH] [--via hook|sweep|manual] [--force] \
     [--deadline-secs N] [--bin PATH] [--no-bloch] \
     [--from TREE] [--to TREE] [--from-file PATH] [--to-file PATH] [--tree TREE]"
        .to_string()
}

/// Register one record in bloch via its editrecord CLI
/// face (the same store the editrecord_* MCP tools serve).
/// `add` first; an existing id is refreshed with `replace`.
/// Registration trouble is reported, never fatal: the store
/// entry exists whether or not its bloch record landed.
fn bloch_register(
    root_path: &Path,
    record: (String, Vec<String>, String, String),
    evidence: &str,
) -> String {
    let bin = std::env::var_os("SCIP_FRESH_BLOCH_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/bloch/bin/bloch"));
    if !bin.exists() {
        return "skipped: bloch binary absent".to_string();
    }
    let store = std::env::var_os("BLOCH_EDITRECORD_STORE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/nonexistent"));
            home.join(".local")
                .join("share")
                .join("bloch")
                .join("edit-records.json")
        });
    let (id, subjects, answer, source) = record;
    let attempt = |op: &str| -> Result<(), String> {
        let mut command = Command::new(&bin);
        command
            .arg("editrecord")
            .arg("--store")
            .arg(&store)
            .arg("--root")
            .arg(root_path)
            .arg(op)
            .arg(&id);
        for subject in &subjects {
            command.arg("--subject").arg(subject);
        }
        command
            .arg("--answer")
            .arg(&answer)
            .arg("--source")
            .arg(&source)
            .arg("--label")
            .arg("sfw")
            .arg("--label-evidence")
            .arg(evidence);
        let output = command
            .output()
            .map_err(|error| format!("spawn bloch: {error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&output.stderr)
                .trim()
                .chars()
                .take(300)
                .collect())
        }
    };
    match attempt("add") {
        Ok(()) => format!("registered (add {id})"),
        Err(first) => match attempt("replace") {
            Ok(()) => format!("registered (replace {id})"),
            Err(second) => format!("failed: add: {first}; replace: {second}"),
        },
    }
}

/// Register one store entry's index record in bloch.
fn register_bloch(manifest: &StoreManifest) -> String {
    bloch_register(
        Path::new(&manifest.mirror_path),
        bloch_record(manifest),
        "scip index metadata for a qompassai SFW code-intelligence repo; no content beyond hashes and paths",
    )
}

/// Register one store entry's census record in bloch (its
/// own id, parallel to the index record). The census
/// manifest carries no machine path by design, so the
/// caller names the repo path the record is rooted at.
fn register_bloch_census(manifest: &CensusManifest, repo_path: &Path) -> String {
    bloch_register(
        repo_path,
        bloch_census_record(manifest),
        "scip textual census metadata for a qompassai SFW code-intelligence repo; counts, hashes and version stamps only, no file content",
    )
}

/// Register one store entry's structural census record in
/// bloch (its own id, parallel to the census record). The
/// manifest carries no machine path by design, so the
/// caller names the repo path the record is rooted at.
fn register_bloch_ts_census(manifest: &TsCensusManifest, repo_path: &Path) -> String {
    bloch_register(
        repo_path,
        bloch_ts_census_record(manifest),
        "scip structural census metadata for a qompassai SFW code-intelligence repo; counts, hashes and version stamps only, no file content",
    )
}

fn print_json(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string())
    );
}

fn run(args: &Args) -> Result<(Value, u8), String> {
    let root = args.root.clone().unwrap_or_else(store_root);
    match args.command.as_str() {
        "ensure" => {
            let outcome = ensure(
                &args.repo,
                &root,
                &EnsureOpts {
                    via: args.via,
                    force: args.force,
                    deadline_secs: args.deadline_secs,
                },
            )
            .map_err(|error| error.to_string())?;
            let mut value = serde_json::to_value(&outcome).map_err(|error| error.to_string())?;
            if let Some(manifest) = &outcome.manifest
                && outcome.action == "generated"
            {
                let bloch = if args.no_bloch {
                    "skipped (--no-bloch)".to_string()
                } else {
                    register_bloch(manifest)
                };
                value["bloch"] = Value::String(bloch);
            }
            if let Some(census) = &outcome.census
                && census.action == "generated"
                && let Some(manifest) = &census.manifest
            {
                let bloch = if args.no_bloch {
                    "skipped (--no-bloch)".to_string()
                } else {
                    register_bloch_census(manifest, &args.repo)
                };
                value["census_bloch"] = Value::String(bloch);
            }
            let code = if outcome.action == "failed" { 1 } else { 0 };
            Ok((value, code))
        }
        "census" => {
            let outcome = ensure_census(&args.repo, &root, args.deadline_secs)
                .map_err(|error| error.to_string())?;
            let mut value = serde_json::to_value(&outcome).map_err(|error| error.to_string())?;
            if outcome.action == "generated"
                && let Some(manifest) = &outcome.manifest
            {
                let bloch = if args.no_bloch {
                    "skipped (--no-bloch)".to_string()
                } else {
                    register_bloch_census(manifest, &args.repo)
                };
                value["bloch"] = Value::String(bloch);
            }
            let code = if outcome.action == "failed" { 1 } else { 0 };
            Ok((value, code))
        }
        "census-diff" => {
            let read_file = |path: &Path| -> Result<CensusManifest, String> {
                let text = std::fs::read_to_string(path)
                    .map_err(|error| format!("read {}: {error}", path.display()))?;
                serde_json::from_str(&text)
                    .map_err(|error| format!("parse {}: {error}", path.display()))
            };
            let (from, to) = match (&args.from_file, &args.to_file) {
                (Some(from_file), Some(to_file)) => (read_file(from_file)?, read_file(to_file)?),
                _ => {
                    let identity = repo_identity(&args.repo);
                    let from_tree = args.from_tree.as_deref().ok_or(
                        "census-diff needs --from and --to tree hashes (or --from-file/--to-file)",
                    )?;
                    let to_tree = args.to_tree.as_deref().ok_or(
                        "census-diff needs --from and --to tree hashes (or --from-file/--to-file)",
                    )?;
                    let from = read_census(&root, &identity, from_tree)
                        .ok_or_else(|| format!("no census in the store for tree {from_tree}"))?;
                    let to = read_census(&root, &identity, to_tree)
                        .ok_or_else(|| format!("no census in the store for tree {to_tree}"))?;
                    (from, to)
                }
            };
            let diff = diff_census(&from, &to);
            let value = serde_json::to_value(&diff).map_err(|error| error.to_string())?;
            Ok((value, 0))
        }
        "ts-census" => {
            let outcome = ensure_ts_census(&args.repo, &root, args.deadline_secs)
                .map_err(|error| error.to_string())?;
            let mut value = serde_json::to_value(&outcome).map_err(|error| error.to_string())?;
            if outcome.action == "generated"
                && let Some(manifest) = &outcome.manifest
            {
                let bloch = if args.no_bloch {
                    "skipped (--no-bloch)".to_string()
                } else {
                    register_bloch_ts_census(manifest, &args.repo)
                };
                value["bloch"] = Value::String(bloch);
            }
            let code = if outcome.action == "failed" { 1 } else { 0 };
            Ok((value, code))
        }
        "ts-census-diff" => {
            let read_file = |path: &Path| -> Result<TsCensusManifest, String> {
                let text = std::fs::read_to_string(path)
                    .map_err(|error| format!("read {}: {error}", path.display()))?;
                serde_json::from_str(&text)
                    .map_err(|error| format!("parse {}: {error}", path.display()))
            };
            let (from, to) = match (&args.from_file, &args.to_file) {
                (Some(from_file), Some(to_file)) => (read_file(from_file)?, read_file(to_file)?),
                _ => {
                    let identity = repo_identity(&args.repo);
                    let from_tree = args
                        .from_tree
                        .as_deref()
                        .ok_or("ts-census-diff needs --from and --to tree hashes (or --from-file/--to-file)")?;
                    let to_tree = args
                        .to_tree
                        .as_deref()
                        .ok_or("ts-census-diff needs --from and --to tree hashes (or --from-file/--to-file)")?;
                    let from = read_ts_census(&root, &identity, from_tree).ok_or_else(|| {
                        format!("no structural census in the store for tree {from_tree}")
                    })?;
                    let to = read_ts_census(&root, &identity, to_tree).ok_or_else(|| {
                        format!("no structural census in the store for tree {to_tree}")
                    })?;
                    (from, to)
                }
            };
            let diff = diff_ts_census(&from, &to);
            let value = serde_json::to_value(&diff).map_err(|error| error.to_string())?;
            Ok((value, 0))
        }
        "status" => {
            let status = freshness_status(&args.repo, &root).map_err(|error| error.to_string())?;
            let value = serde_json::to_value(&status).map_err(|error| error.to_string())?;
            Ok((value, 0))
        }
        "backfill" => {
            let outcome = backfill(&args.repo, &root, args.tree.as_deref(), args.deadline_secs)
                .map_err(|error| error.to_string())?;
            let mut value = serde_json::to_value(&outcome).map_err(|error| error.to_string())?;
            if let Some(manifest) = &outcome.manifest
                && outcome.action == "backfilled"
            {
                let bloch = if args.no_bloch {
                    "skipped (--no-bloch)".to_string()
                } else {
                    register_bloch(manifest)
                };
                value["bloch"] = Value::String(bloch);
            }
            let code = if outcome.action == "failed" { 1 } else { 0 };
            Ok((value, code))
        }
        "sweep" => {
            let report = sweep(&root, args.deadline_secs);
            let mut entries: Vec<Value> = Vec::new();
            for entry in &report.entries {
                let mut value = serde_json::to_value(entry).map_err(|error| error.to_string())?;
                if let Some(manifest) = &entry.manifest {
                    let bloch = if args.no_bloch {
                        "skipped (--no-bloch)".to_string()
                    } else {
                        register_bloch(manifest)
                    };
                    value["bloch"] = Value::String(bloch);
                }
                if let Some(census) = &entry.census {
                    let bloch = if args.no_bloch {
                        "skipped (--no-bloch)".to_string()
                    } else {
                        register_bloch_census(census, Path::new(&entry.repo_path))
                    };
                    value["census_bloch"] = Value::String(bloch);
                }
                entries.push(value);
            }
            let value = json!({
                "checked": report.checked,
                "generated": report.generated,
                "current": report.current,
                "deferred": report.deferred,
                "failed": report.failed,
                "entries": entries,
            });
            // A completed sweep exits 0 even when individual
            // repos failed: per-repo failure is data in the
            // report (the systemd unit's job is the sweep, not
            // any one repo's indexability). A sweep that could
            // not run at all never reaches this value.
            Ok((value, 0))
        }
        "install-hooks" => {
            let changed =
                install_hooks(&args.repo, &args.bin).map_err(|error| error.to_string())?;
            Ok((
                json!({"repo": args.repo.display().to_string(), "changed": changed}),
                0,
            ))
        }
        "uninstall-hooks" => {
            let changed = uninstall_hooks(&args.repo).map_err(|error| error.to_string())?;
            Ok((
                json!({"repo": args.repo.display().to_string(), "changed": changed}),
                0,
            ))
        }
        "indexers" => {
            let registry = IndexerRegistry::load(&root);
            let mut value = serde_json::to_value(&registry).map_err(|error| error.to_string())?;
            if Path::new(&args.repo).join(".git").exists() {
                let status =
                    freshness_status(&args.repo, &root).map_err(|error| error.to_string())?;
                value["coverage"] =
                    serde_json::to_value(&status.coverage).map_err(|error| error.to_string())?;
            }
            Ok((value, 0))
        }
        other => Err(format!("unknown command {other}\n{}", usage())),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(args) => args,
        Err(detail) => {
            eprintln!("{detail}");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok((value, code)) => {
            print_json(&value);
            ExitCode::from(code)
        }
        Err(detail) => {
            eprintln!("scip-fresh: {detail}");
            ExitCode::from(1)
        }
    }
}
