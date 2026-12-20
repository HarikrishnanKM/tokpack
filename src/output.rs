use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

pub struct ProcessedFile {
    pub rel_path: String,
    pub content: String,
    pub raw_size: u64,
}

pub fn assemble_bundle(entries: &mut [ProcessedFile]) -> String {
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let total_cap: usize = entries
        .iter()
        .map(|e| 10 + e.rel_path.len() + 1 + e.content.len() + 1)
        .sum();
    let mut bundle = String::with_capacity(total_cap);

    for entry in entries.iter() {
        bundle.push_str("### FILE: ");
        bundle.push_str(&entry.rel_path);
        bundle.push('\n');
        let trimmed = entry.content.trim_end_matches('\n');
        if !trimmed.is_empty() {
            bundle.push_str(trimmed);
            bundle.push('\n');
        }
    }

    bundle
}

pub fn write_output(bundle: &str, output_path: Option<&Path>) -> io::Result<()> {
    match output_path {
        Some(path) => {
            let file = File::create(path)?;
            let mut writer = BufWriter::new(file);
            writer.write_all(bundle.as_bytes())?;
            writer.flush()?;
        }
        None => {
            let stdout = io::stdout();
            let lock = stdout.lock();
            let mut writer = BufWriter::new(lock);
            writer.write_all(bundle.as_bytes())?;
            writer.flush()?;
        }
    }
    Ok(())
}
