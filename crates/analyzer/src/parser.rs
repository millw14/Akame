//! Source-file discovery and parsing utilities.
//!
//! ## Security Considerations
//! - Only `.rs` files are collected; symlinks outside the project tree are skipped.
//! - No file is written or modified — strictly read-only traversal.

use akame_core::error::AkameResult;
use std::path::Path;
use walkdir::WalkDir;

use crate::error::walkdir_error;

/// Recursively collect all `.rs` file paths under `root`.
pub fn collect_rust_sources(root: &Path) -> AkameResult<Vec<String>> {
    let mut paths = Vec::new();

    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            !name.starts_with('.') && name != "target" && name != "node_modules"
        })
    {
        let entry = entry.map_err(walkdir_error)?;
        if entry.file_type().is_file() {
            if let Some(ext) = entry.path().extension() {
                if ext == "rs" {
                    paths.push(entry.path().display().to_string());
                }
            }
        }
    }

    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn collects_rs_files() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let sub = dir.path().join("src");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("lib.rs"), "fn main() {}").unwrap();
        fs::write(sub.join("notes.txt"), "not rust").unwrap();

        let files = collect_rust_sources(dir.path()).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("lib.rs"));
    }
}
