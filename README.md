# Akame

**Solana's first adversarial AI red-team auditor & intelligent fuzzer.**

Named after the elite red-eyed assassin — precise, deadly, and always one step ahead of threats. Akame one-shots hidden vulnerabilities before attackers can exploit them.

Designed to prevent Drift-protocol-style exploits (durable nonce + governance takeover + economic manipulation) and make Solana dramatically safer.

## What It Does

Point Akame at any Anchor/Solana program (or full repo) and receive:

| Module | Purpose |
|--------|---------|
| **Static Analyzer** | Parses Rust source via `syn`, detects missing signers, unchecked accounts, unsafe patterns |
| **Fuzzer Generator** | Auto-generates Trident-compatible fuzz harnesses targeting near-100% branch coverage |
| **Red-Team Simulator** | Durable nonce abuse, multisig pre-signing, governance bypass, economic attacks, cross-program contagion |
| **Infrastructure Scanner** | Audits Anchor.toml, deploy scripts, RPC config, hardcoded secrets, permission models |
| **Reporter** | Human-readable Markdown + machine-readable JSON reports with severity ratings and fix suggestions |

## Architecture

```
akame/
  cli/                      # clap-based CLI binary (akame)
  programs/akame/           # On-chain program (audit registry)
  crates/
    core/                   # Shared types, traits, errors, config
    analyzer/               # Static + semantic analysis engine
    fuzzer-generator/       # AI-driven fuzz harness generator
    red-team/               # Adversarial simulation suite
      durable_nonce.rs      #   Durable nonce pre-signing attacks
      governance.rs         #   Governance timelock bypass
      economic.rs           #   Fake collateral, oracle manipulation
      cross_program.rs      #   CPI contagion, re-entrancy
    infra-scanner/          # Config, deploy, RPC, secrets scanner
    reporter/               # Markdown + JSON report generation
  tests/                    # Integration tests
  trident-tests/            # Trident fuzz harnesses
```

## Requirements

- Rust 1.85+ (enforced via `rust-toolchain.toml`)
- Anchor 0.30+
- Solana CLI tools (for program deployment testing)

## Quick Start

```bash
# Clone and build
git clone https://github.com/akame-red/akame.git
cd akame
cargo build --release

# Run a full audit on a target project
./target/release/akame --project /path/to/anchor-project audit

# Run only static analysis
./target/release/akame --project /path/to/anchor-project analyze

# Generate fuzz harnesses
./target/release/akame --project /path/to/anchor-project fuzz

# Run red-team simulations
./target/release/akame --project /path/to/anchor-project red-team

# Scan infrastructure
./target/release/akame --project /path/to/anchor-project scan-infra

# Set a risk threshold (exit code 1 if exceeded)
./target/release/akame --project . --fail-threshold 50 audit

# JSON output
./target/release/akame --project . --format json audit
```

## Running Tests

```bash
# Unit tests across all crates
cargo test --workspace

# Integration tests only
cargo test --test integration_test
```

## Security Philosophy

- Every function, every account has strict validation.
- No `unwrap()` or `panic!()` in production paths.
- Custom errors with `#[error]` macros throughout.
- All findings include severity, category, location, and remediation.
- Reports never expose raw secret values.
- The tool itself is significantly harder to exploit than the programs it audits.

## License

MIT
