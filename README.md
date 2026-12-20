# tokpack

`tokpack` is a fast, native Rust CLI pre-filter that prepares **YAML** (`.yaml`, `.yml`) and **HCL/Terraform** (`.tf`, `.tfvars`, `.hcl`) files for LLM consumption.

Before sending pipeline, manifest, or infrastructure files to an AI tool, `tokpack`:

1. **Compacts:** strips comments, blank lines, alignment padding, and trailing whitespace while preserving structure, key/attribute order, variable references, and relative file paths.
2. **Redacts:** masks secrets, URLs, GUIDs, and hash-like values locally using deterministic placeholders (`<URL:xxxxxx>`, `<GUID:xxxxxx>`, `<HASH:xxxxxx>`) generated from FNV-1a 64-bit hashes so cross-file context stays intact.

Supported on **macOS** and **Linux** (Windows via WSL only).

## Build & Usage

```bash
cargo build --release
./target/release/tokpack ./test_data --stats -o ./out.txt
cat ./out.txt
./target/release/tokpack ./test_data | pbcopy      # macOS
cargo test
```

### CLI Options

- `<PATH>` or `--input` / `-i <PATH>`: input file or directory (mutually exclusive; required).
- `--output` / `-o <PATH>`: write the UTF-8 (no BOM) bundle to a file instead of stdout.
- `--stats`: print file counts, elapsed time, raw vs. output bytes (% reduction), and `est. tokens (chars/4)` to **stderr only**.

Directory traversal respects `.gitignore` and skips `.git/`, `.terraform/`, `*.tfstate`, `*.tfstate.*`, and all `.json` files. Malformed YAML/HCL or invalid UTF-8 files log a warning to stderr, increment the skipped count, and exit `0`.

## Demo

### YAML (before → after)

Before (`test_data/manifests/k8s-multi.yml`, excerpt):

```yaml
# Multi-document Kubernetes manifest (synthetic example)
apiVersion: v1
kind: Secret
metadata:
  name: orders-secret
  namespace: orders
type: Opaque
data:
  db-password: c3ludGhldGljUGFzc3dvcmQ=
  signing-key: c3ludGhldGljU2lnbmluZ0tleQ==
stringData:
  api-token: fake-api-token-value
  empty-note: ""
```

After:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: orders-secret
  namespace: orders
type: Opaque
data:
  db-password: <REDACTED>
  signing-key: <REDACTED>
stringData:
  api-token: <REDACTED>
  empty-note: ''
```

### HCL / Terraform (before → after)

Before (`test_data/terraform/terraform.tfvars`):

```hcl
# Synthetic tfvars file
subscription_id = "11111111-2222-3333-4444-555555555555"
tenant_id       = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
client_id       = "99999999-8888-7777-6666-555555555555"
client_secret   = "syntheticClientSecretValue"
location        = "eastus2"
env             = "staging"
```

After:

```hcl
### FILE: terraform.tfvars
subscription_id="<GUID:1d58f9>"
tenant_id="<GUID:a00eb9>"
client_id="<GUID:8f5891>"
client_secret="<REDACTED>"
location="eastus2"
env="staging"
```

### Sample `--stats` output

Running `./target/release/tokpack ./test_data --stats -o ./out.txt`:

```text
warning: skipping broken/invalid.yml (YAML error: did not find expected ',' or ']' at line 4 column 16, while parsing a flow sequence at line 3 column 13)
files processed: 8, skipped: 3, elapsed: 1 ms
bytes: 7186 -> 5660 (21.2% reduction)
est. tokens (chars/4): 1796 -> 1415
```

## Known Limitations

- `.json` files are not yet supported (planned next add-on) and are skipped.
- YAML anchors/aliases are expanded by the parser (merge keys `<<` are kept literally).
- YAML and HCL formatting is normalized, so quote styles may change.
- Token counts are rough estimates (`chars / 4`), not real tokenizer counts.
- Windows is supported via WSL only.
- URL masking currently targets `http://` and `https://` URLs (non-HTTP URIs such as `postgres://user:pass@host` are not matched by the URL rule).
- Masking is pattern-based, so always review the output before sharing.

## Roadmap

- JSON support (e.g. Entra app manifests)
- Custom rule file (`tokpack.toml`)
- Real token counting
- Windows-native build
- CI integration
