//! # Integration Tests
//!
//! End-to-end tests that exercise the full Akame pipeline against fixture
//! projects.
//!
//! ## Security Considerations
//! - Tests use temporary directories; no persistent state is modified.
//! - Fixture programs intentionally contain vulnerabilities for detection testing.

use std::fs;
use std::path::Path;

use akame_analyzer::AnchorAnalyzer;
use akame_core::traits::{Analyzer, Reporter, Scanner, Simulator};
use akame_infra_scanner::InfraScanner;
use akame_red_team::RedTeamSuite;
use akame_reporter::MarkdownReporter;

/// Create a minimal Anchor-style fixture project in a temp dir.
fn create_fixture(dir: &Path) {
    let programs = dir.join("programs").join("vulnerable").join("src");
    fs::create_dir_all(&programs).unwrap();

    // Intentionally vulnerable: no Signer field in Accounts struct.
    fs::write(
        programs.join("lib.rs"),
        r#"
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod vulnerable {
    use super::*;

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, TokenVault>,
    pub system_program: Program<'info, System>,
}

#[account]
pub struct TokenVault {
    pub balance: u64,
}
"#,
    )
    .unwrap();

    // Anchor.toml
    fs::write(
        dir.join("Anchor.toml"),
        r#"
[provider]
cluster = "Localnet"
wallet = "~/.config/solana/id.json"
"#,
    )
    .unwrap();
}

#[test]
fn full_pipeline_detects_missing_signer() {
    let dir = tempfile::tempdir().unwrap();
    create_fixture(dir.path());

    let analyzer = AnchorAnalyzer::new();
    let findings = analyzer.analyze(dir.path()).unwrap();

    assert!(
        findings.iter().any(|f| f.id.contains("SA-001")),
        "Expected SA-001 (missing signer) finding, got: {findings:#?}"
    );
}

#[test]
fn infra_scanner_runs_on_fixture() {
    let dir = tempfile::tempdir().unwrap();
    create_fixture(dir.path());

    let scanner = InfraScanner::new();
    let findings = scanner.scan(dir.path()).unwrap();

    // The fixture has a valid Anchor.toml, so INFRA-001 should NOT be present.
    assert!(
        !findings.iter().any(|f| f.id == "INFRA-001"),
        "Should not report missing Anchor.toml"
    );
}

#[test]
fn red_team_suite_runs_without_error() {
    let dir = tempfile::tempdir().unwrap();
    create_fixture(dir.path());

    let suite = RedTeamSuite::full();
    let findings = suite.simulate(dir.path()).unwrap();
    let _ = findings;
}

#[test]
fn markdown_report_generates() {
    let dir = tempfile::tempdir().unwrap();
    create_fixture(dir.path());

    let analyzer = AnchorAnalyzer::new();
    let findings = analyzer.analyze(dir.path()).unwrap();

    let reporter = MarkdownReporter::new();
    let report = reporter.generate_report("test-project", findings).unwrap();
    let md = reporter.render(&report).unwrap();

    assert!(md.contains("Akame Audit Report"));
    assert!(md.contains("test-project"));
}
