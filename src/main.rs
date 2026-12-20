mod discover;
mod hcl;
mod mask;
mod output;
mod yaml;

use clap::Parser;
use discover::FileKind;
use output::ProcessedFile;
use rayon::prelude::*;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(
    name = "tokpack",
    version,
    about = "Compact and redact YAML and HCL/Terraform files for LLM consumption"
)]
struct Cli {
    /// Input file or directory path
    #[arg(value_name = "PATH", conflicts_with = "input")]
    path: Option<PathBuf>,

    /// Input file or directory path
    #[arg(short = 'i', long = "input", value_name = "PATH")]
    input: Option<PathBuf>,

    /// Write output bundle to file (UTF-8, no BOM) instead of stdout
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    output: Option<PathBuf>,

    /// Print processing statistics to stderr
    #[arg(long = "stats")]
    stats: bool,
}

fn main() -> ExitCode {
    let start = Instant::now();
    let cli = Cli::parse();

    let Some(input_path) = cli.path.or(cli.input) else {
        eprintln!("error: missing input path (provide <PATH> or --input <PATH>)");
        return ExitCode::FAILURE;
    };

    if !input_path.exists() {
        eprintln!("error: input path does not exist: {}", input_path.display());
        return ExitCode::FAILURE;
    }

    // Stage 1: Discover
    let discovery = discover::discover(&input_path);
    let skipped = AtomicUsize::new(discovery.skipped);
    let raw_chars = AtomicU64::new(0);

    // Stage 2: Parallel Process
    let mut processed: Vec<ProcessedFile> = discovery
        .files
        .par_iter()
        .filter_map(|file| {
            let bytes = match fs::read(&file.abs_path) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("warning: skipping {} (read error: {err})", file.rel_path);
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            };

            let file_size = bytes.len() as u64;
            let text_bytes = strip_utf8_bom(&bytes);
            let text = match std::str::from_utf8(text_bytes) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("warning: skipping {} (invalid UTF-8: {err})", file.rel_path);
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            };

            let rendered = match file.kind {
                FileKind::Yaml => match yaml::process_yaml(text) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("warning: skipping {} (YAML error: {err})", file.rel_path);
                        skipped.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                },
                FileKind::Hcl => match hcl::process_hcl(text) {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("warning: skipping {} (HCL error: {err})", file.rel_path);
                        skipped.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                },
            };

            raw_chars.fetch_add(text.chars().count() as u64, Ordering::Relaxed);

            Some(ProcessedFile {
                rel_path: file.rel_path.clone(),
                content: rendered,
                raw_size: file_size,
            })
        })
        .collect();

    // Stage 3: Assemble & Write
    let files_processed = processed.len();
    let files_skipped = skipped.load(Ordering::Relaxed);
    let total_raw_bytes: u64 = processed.iter().map(|f| f.raw_size).sum();
    let total_raw_chars = raw_chars.load(Ordering::Relaxed);

    let bundle = output::assemble_bundle(&mut processed);
    let out_bytes = bundle.len() as u64;
    let out_chars = bundle.chars().count() as u64;

    if let Err(err) = output::write_output(&bundle, cli.output.as_deref()) {
        eprintln!("error: failed to write output: {err}");
        return ExitCode::FAILURE;
    }

    if cli.stats {
        let elapsed_ms = start.elapsed().as_millis();
        let saved_bytes = total_raw_bytes.saturating_sub(out_bytes);
        let pct_reduction = if total_raw_bytes == 0 {
            0.0
        } else {
            (saved_bytes as f64 / total_raw_bytes as f64) * 100.0
        };
        let raw_tokens = total_raw_chars / 4;
        let out_tokens = out_chars / 4;

        eprintln!(
            "files processed: {files_processed}, skipped: {files_skipped}, elapsed: {elapsed_ms} ms"
        );
        eprintln!(
            "bytes: {total_raw_bytes} -> {out_bytes} ({pct_reduction:.1}% reduction)"
        );
        eprintln!("est. tokens (chars/4): {raw_tokens} -> {out_tokens}");
    }

    ExitCode::SUCCESS
}

fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)
}
