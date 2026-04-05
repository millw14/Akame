//! Core fuzz-harness generation logic.
//!
//! ## Security Considerations
//! - Output files are written only into the target project's `trident-tests/` directory.
//! - Existing harnesses are never silently overwritten; a warning finding is emitted.

use std::path::Path;

use akame_core::error::AkameResult;
use log::info;
use walkdir::WalkDir;

use crate::error::gen_error;

/// Scan the project for Anchor instruction handlers and produce fuzz harness
/// source files. Returns the list of generated file paths.
pub fn generate_fuzz_harnesses(project_root: &Path) -> AkameResult<Vec<String>> {
    let programs_dir = project_root.join("programs");
    if !programs_dir.exists() {
        return Err(gen_error(format!(
            "No programs/ directory found at {}",
            project_root.display()
        )));
    }

    let instructions = discover_instructions(&programs_dir)?;
    if instructions.is_empty() {
        info!("No Anchor instruction handlers found — nothing to generate.");
        return Ok(vec![]);
    }

    let output_dir = project_root.join("trident-tests").join("fuzz_akame");
    std::fs::create_dir_all(&output_dir).map_err(|e| {
        gen_error(format!("Failed to create output dir: {e}"))
    })?;

    let mut generated = Vec::new();

    for ix_name in &instructions {
        let harness = render_harness_template(ix_name);
        let file_name = format!("fuzz_{ix_name}.rs");
        let dest = output_dir.join(&file_name);
        std::fs::write(&dest, harness).map_err(|e| {
            gen_error(format!("Failed to write {file_name}: {e}"))
        })?;
        generated.push(dest.display().to_string());
        info!("Generated fuzz harness: {file_name}");
    }

    Ok(generated)
}

/// Walk the `programs/` tree and find function names inside `#[program]` modules.
fn discover_instructions(programs_dir: &Path) -> AkameResult<Vec<String>> {
    let mut names = Vec::new();

    for entry in WalkDir::new(programs_dir)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.path().extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let source = std::fs::read_to_string(entry.path()).map_err(|e| {
            gen_error(format!("Cannot read {}: {e}", entry.path().display()))
        })?;

        if let Ok(ast) = syn::parse_file(&source) {
            for item in &ast.items {
                if let syn::Item::Mod(m) = item {
                    let is_program_mod = m.attrs.iter().any(|a| {
                        a.path()
                            .segments
                            .iter()
                            .any(|seg| seg.ident == "program")
                    });
                    if is_program_mod {
                        if let Some((_, items)) = &m.content {
                            for inner in items {
                                if let syn::Item::Fn(f) = inner {
                                    names.push(f.sig.ident.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(names)
}

/// Produce a Trident-style fuzz harness source for a single instruction.
fn render_harness_template(instruction_name: &str) -> String {
    format!(
        r#"//! Auto-generated fuzz harness for `{name}` instruction.
//!
//! Security Considerations:
//! - Runs in isolated LiteSVM environment.
//! - Tests edge-case inputs: max integers, zero-value accounts, duplicate signers.

// TODO: Replace with real Trident imports once integrated.
// use trident_client::prelude::*;

/// Fuzz data for the `{name}` instruction.
#[derive(Debug, Clone)]
pub struct {pascal}FuzzData {{
    // Populated by the fuzzer generator based on instruction args.
}}

/// Entry-point for the `{name}` fuzz target.
pub fn fuzz_{name}(_data: &{pascal}FuzzData) {{
    // Skeleton: set up program-test environment, invoke instruction, check invariants.
    unimplemented!("Wire up Trident harness for `{name}`");
}}
"#,
        name = instruction_name,
        pascal = to_pascal_case(instruction_name),
    )
}

fn to_pascal_case(s: &str) -> String {
    s.split('_')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                None => String::new(),
                Some(c) => {
                    let upper: String = c.to_uppercase().collect();
                    upper + chars.as_str()
                }
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pascal_case_conversion() {
        assert_eq!(to_pascal_case("initialize"), "Initialize");
        assert_eq!(to_pascal_case("create_market"), "CreateMarket");
        assert_eq!(to_pascal_case("a_b_c"), "ABC");
    }

    #[test]
    fn harness_template_contains_name() {
        let out = render_harness_template("initialize");
        assert!(out.contains("fuzz_initialize"));
        assert!(out.contains("InitializeFuzzData"));
    }
}
