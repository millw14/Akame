//! # Akame CLI
//!
//! Command-line interface for the Akame adversarial AI red-team auditor.
//! Binary name: `akame`.
//!
//! ## Security Considerations
//! - The CLI never transmits data externally; all processing is local.
//! - Exit code 1 signals that findings exceed the configured risk threshold.
//! - Secrets found during infrastructure scanning are never printed to stdout.

use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand};
use log::info;

use akame_analyzer::AnchorAnalyzer;
use akame_core::error::AkameResult;
use akame_core::traits::{Analyzer, FuzzerGenerator, Reporter, Scanner, Simulator};
use akame_core::Finding;
use akame_fuzzer_generator::AkameFuzzerGenerator;
use akame_infra_scanner::InfraScanner;
use akame_red_team::RedTeamSuite;
use akame_reporter::{JsonReporter, MarkdownReporter};

#[derive(Parser)]
#[command(
    name = "akame",
    about = "Akame — Solana adversarial AI red-team auditor & intelligent fuzzer",
    version,
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Path to the target Solana/Anchor project root.
    #[arg(short, long, default_value = ".")]
    project: PathBuf,

    /// Output directory for reports.
    #[arg(short, long, default_value = "./akame-output")]
    output: PathBuf,

    /// Risk-score threshold (0-100). CLI exits with code 1 if exceeded.
    #[arg(long)]
    fail_threshold: Option<u8>,

    /// Output format: markdown or json.
    #[arg(long, default_value = "markdown")]
    format: OutputFormat,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum OutputFormat {
    Markdown,
    Json,
}

#[derive(Subcommand)]
enum Commands {
    /// Run static and semantic analysis on the target program.
    Analyze,
    /// Generate intelligent fuzz harnesses.
    Fuzz,
    /// Run adversarial red-team simulations.
    RedTeam,
    /// Scan infrastructure (configs, deploy scripts, RPC, permissions).
    ScanInfra,
    /// Generate a report from a previous audit JSON.
    Report {
        /// Path to a findings JSON file.
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Run the full audit pipeline (analyze + fuzz + red-team + scan + report).
    Audit,
}

fn main() {
    env_logger::init();
    let cli = Cli::parse();

    if let Err(e) = run(cli) {
        eprintln!("akame: error: {e}");
        process::exit(2);
    }
}

fn run(cli: Cli) -> AkameResult<()> {
    let project = &cli.project;
    let output = &cli.output;
    std::fs::create_dir_all(output)?;

    match cli.command {
        Commands::Analyze => {
            let findings = run_analyze(project)?;
            write_and_maybe_fail(&cli, &findings)?;
        }
        Commands::Fuzz => {
            let generated = run_fuzz(project)?;
            info!("Generated {} fuzz harnesses", generated.len());
            for path in &generated {
                println!("  -> {path}");
            }
        }
        Commands::RedTeam => {
            let findings = run_red_team(project)?;
            write_and_maybe_fail(&cli, &findings)?;
        }
        Commands::ScanInfra => {
            let findings = run_scan_infra(project)?;
            write_and_maybe_fail(&cli, &findings)?;
        }
        Commands::Report { ref input } => {
            let data = std::fs::read_to_string(input)?;
            let findings: Vec<Finding> = serde_json::from_str(&data)?;
            write_and_maybe_fail(&cli, &findings)?;
        }
        Commands::Audit => {
            info!("Running full Akame audit pipeline...");
            let mut all_findings = Vec::new();

            all_findings.extend(run_analyze(project)?);
            let _ = run_fuzz(project); // fuzz generation is best-effort
            all_findings.extend(run_red_team(project)?);
            all_findings.extend(run_scan_infra(project)?);

            write_and_maybe_fail(&cli, &all_findings)?;
        }
    }

    Ok(())
}

fn run_analyze(project: &PathBuf) -> AkameResult<Vec<Finding>> {
    info!("Running static analysis...");
    let analyzer = AnchorAnalyzer::new();
    analyzer.analyze(project)
}

fn run_fuzz(project: &PathBuf) -> AkameResult<Vec<String>> {
    info!("Generating fuzz harnesses...");
    let gen = AkameFuzzerGenerator::new();
    gen.generate(project)
}

fn run_red_team(project: &PathBuf) -> AkameResult<Vec<Finding>> {
    info!("Running red-team simulations...");
    let suite = RedTeamSuite::full();
    suite.simulate(project)
}

fn run_scan_infra(project: &PathBuf) -> AkameResult<Vec<Finding>> {
    info!("Scanning infrastructure...");
    let scanner = InfraScanner::new();
    scanner.scan(project)
}

fn write_and_maybe_fail(cli: &Cli, findings: &[Finding]) -> AkameResult<()> {
    let project_name = cli
        .project
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".into());

    let (report, rendered) = match cli.format {
        OutputFormat::Markdown => {
            let r = MarkdownReporter::new();
            let report = r.generate_report(&project_name, findings.to_vec())?;
            let rendered = r.render(&report)?;
            (report, rendered)
        }
        OutputFormat::Json => {
            let r = JsonReporter::new();
            let report = r.generate_report(&project_name, findings.to_vec())?;
            let rendered = r.render(&report)?;
            (report, rendered)
        }
    };

    let ext = match cli.format {
        OutputFormat::Markdown => "md",
        OutputFormat::Json => "json",
    };
    let report_path = cli.output.join(format!("akame-report.{ext}"));
    std::fs::write(&report_path, &rendered)?;
    println!("Report written to {}", report_path.display());

    // Always write the JSON findings for the `report` subcommand
    let findings_path = cli.output.join("findings.json");
    let json = serde_json::to_string_pretty(findings)?;
    std::fs::write(&findings_path, json)?;

    println!(
        "\nRisk score: {}/100  |  Critical: {}  High: {}  Medium: {}  Low: {}  Info: {}",
        report.summary.risk_score,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
        report.summary.info,
    );

    if let Some(threshold) = cli.fail_threshold {
        if report.summary.risk_score > threshold {
            eprintln!(
                "FAIL: Risk score {} exceeds threshold {}",
                report.summary.risk_score, threshold
            );
            process::exit(1);
        }
    }

    Ok(())
}
