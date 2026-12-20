use ignore::WalkBuilder;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Yaml,
    Hcl,
}

#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub kind: FileKind,
}

#[derive(Debug, Default)]
pub struct DiscoveryResult {
    pub files: Vec<DiscoveredFile>,
    pub skipped: usize,
}

pub fn discover(input: &Path) -> DiscoveryResult {
    let mut result = DiscoveryResult::default();

    if input.is_file() {
        if is_always_skipped_path(input) {
            eprintln!("warning: skipping excluded file {}", input.display());
            result.skipped += 1;
            return result;
        }
        match classify_extension(input) {
            Some(kind) => {
                let rel_path = input
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| input.to_string_lossy().into_owned());
                result.files.push(DiscoveredFile {
                    abs_path: input.to_path_buf(),
                    rel_path,
                    kind,
                });
            }
            None => {
                eprintln!(
                    "warning: skipping unsupported file type {}",
                    input.display()
                );
                result.skipped += 1;
            }
        }
        return result;
    }

    let walker = WalkBuilder::new(input)
        .hidden(false)
        .filter_entry(|entry| {
            let path = entry.path();
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return !is_terraform_dir(path) && !is_git_dir(path);
            }
            true
        })
        .build();

    for entry in walker {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.path();
        if is_always_skipped_path(path) {
            result.skipped += 1;
            continue;
        }
        let Some(kind) = classify_extension(path) else {
            continue;
        };
        let rel_path = path
            .strip_prefix(input)
            .unwrap_or(path)
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");

        result.files.push(DiscoveredFile {
            abs_path: path.to_path_buf(),
            rel_path,
            kind,
        });
    }

    result
}

fn is_git_dir(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == ".git")
}

fn is_terraform_dir(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == ".terraform")
}

fn is_always_skipped_path(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(s) = comp {
            if s == ".terraform" {
                return true;
            }
        }
    }

    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".tfstate") || lower.contains(".tfstate.") || lower.ends_with(".json")
}

pub fn classify_extension(path: &Path) -> Option<FileKind> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "yaml" | "yml" => Some(FileKind::Yaml),
        "tf" | "tfvars" | "hcl" => Some(FileKind::Hcl),
        _ => None,
    }
}
