# Realme GT 2 Pro ColorOS / OxygenOS 16–17 Porter v2

Clean Python 3 + Rust ROM porting toolkit for **Realme GT 2 Pro** (`RMX3300` / `RMX3301` / `RE547F` / `RED8ACL1`) targeting **ColorOS / OxygenOS 16–17**.

Repository: [`dollbluesvanus0/gt2pro-coloros-porter`](https://github.com/dollbluesvanus0/gt2pro-coloros-porter)

## Architecture

- **`porter/`** — Python 3.11+ pipeline orchestrator:
  - `porter/config.py` — `PortConfig` loader (`CLI flags > PORT_* env vars > port.toml > defaults`).
  - `porter/context.py` — `PortContext` workspace paths, command runner, Rust tool bridge, and filesystem metadata registration.
  - `porter/stages/` — Modular pipeline stages executed in order:
    `fetch` → `extract` → `kernel` → `debloat` → `patch_system` → `patch_apps` → `play_integrity` → `pack` → `upload`.
  - `porter/github.py` & `porter/tools_fetch.py` — GitHub release asset fetching, SHA-256 verification, and on-demand downloading of `apktool`, `apkeditor`, `smali`/`baksmali`, and `ksud`.
- **`tools-rust/`** — Rust Cargo workspace compiled into a single `coloros-tools` binary staged at `bin/linux-x86_64/coloros-tools`:
  - `rom-fs-patcher`, `dex-patcher`, `smali-patcher`, `prop-tool`, `xml-tool`, `rom-ops`, `payload-gen`, and `coloros-common`.
- **`bin/` & `data/`** — Prebuilt Linux partition utilities, fastboot flash scripts (`bin/flash/`), donor debloat lists, property compatibility tables, Android 17 compatibility overlays, and Bruce device XMLs.

## Configuration (`port.toml`)

All porting options are defined declaratively in [`port.toml`](port.toml) under sections `[rom]`, `[pack]`, `[kernel]`, `[play_integrity]`, `[apps]`, `[tweaks]`, and `[upload]`.

Precedence (highest to lowest):

1. CLI flags (`./port.py ...` / `python3 -m porter ...`)
2. `PORT_<FIELD>` environment variables (plus aliases `BASE_ROM_URL`, `PORT_ROM_URL`, `SECOND_PORT_ROM_URL`, `PIXELDRAIN_API_KEY`)
3. `port.toml`
4. Built-in defaults

Inspect the effective merged configuration at any time:

```bash
python3 -m porter --dump-config
```

## CLI Usage

Run via `./port.py` or `python3 -m porter`:

```bash
# List available pipeline stages
./port.py --list-stages

# Full OTA port using URLs or local ROM paths
python3 -m porter \
  --base "https://example.com/RMX3300_base.zip" \
  --port "https://example.com/ColorOS16_donor.zip" \
  --pack-method ota

# Fastboot output with a second hybrid donor ROM
./port.py \
  --base /path/to/base.zip \
  --port /path/to/donor.zip \
  --second-port /path/to/oos_donor.zip \
  --pack-method fastboot

# Run specific stages only
python3 -m porter --stages fetch,extract,kernel

# Pre-fetch on-demand Java/KSU tools into assets/tools/
python3 -m porter --fetch-tools all
```

Key CLI flags:

- `--base`, `--port`, `--second-port` — Base and donor ROM URLs or local paths
- `--pack-method {ota,fastboot}` — Recovery `payload.bin` OTA zip or fastboot `super.zst` package
- `--ota-engine {auto,rust,delta,stock}`, `--erofs-compression`, `--payload-compression {fast-xz,xz,bz2,none}`
- `--ext4`, `--no-encrypt`, `--pack-jobs`, `--patch-jobs`
- `--kernel-tag`, `--custom-kernel`, `--custom-recovery`, `--custom-dtbo`, `--custom-vendor-boot`
- `-c / --config`, `--work-dir`, `--stages`, `--list-stages`, `--dump-config`, `--fetch-tools`

## Synced Kernel Releases

By default, the `kernel` stage pulls synchronized **AnyKernel3** kernel packages and matching **`susfs4ksu`** modules from [`dollbluesvanus0/android_kernel_common_oneplus_sm8450`](https://github.com/dollbluesvanus0/android_kernel_common_oneplus_sm8450):

- `kernel_release_tag = "latest"` (default) fetches the latest release tag.
- Pin a specific release tag with `--kernel-tag <tag>` or `PORT_KERNEL_RELEASE_TAG=<tag>`.
- Use `--kernel-tag local` together with `--custom-kernel`, `--custom-recovery`, `--custom-dtbo`, or `--custom-vendor-boot` to supply local images instead.

## Play Integrity Preset

When `enable_play_integrity_preset = true` (default), the `play_integrity` stage bundles:

- **`susfs4ksu`** — matched to the synced kernel release from `dollbluesvanus0/android_kernel_common_oneplus_sm8450`
- **`ReZygisk`** — fetched from `PerformanC/ReZygisk`
- **`PlayIntegrityFork`** — fetched from `osm0sis/PlayIntegrityFork`
- **Optional `TEESimulator`** — enabled when `teesim_payload_url` / `PORT_TEESIM_PAYLOAD_URL` is set
- **Optional attestation keybox** — supplied via `pi_keybox_path` / `PORT_PI_KEYBOX_PATH` (or base64 secret `PI_KEYBOX_XML_B64` in CI, decoded to a `0600` temp file and shredded on exit). Never commit `keybox.xml` to the repository.

## GitHub Actions

### `CI` (`.github/workflows/ci.yml`)

Runs automatically on `push`, `pull_request`, and `workflow_dispatch`:
- `python-tests` (`ubuntu-24.04`): byte-compiles `porter` and `tests` and runs `unittest`.
- `rust-tests` (`ubuntu-24.04`): runs `cargo test --workspace` inside `tools-rust`.

### `Port ROM` (`.github/workflows/port-rom.yml`)

Manual `workflow_dispatch` workflow that builds `coloros-tools`, validates pre-flight tests, runs `python3 -m porter`, and uploads the packaged ROM to Pixeldrain.

**Required & optional repository secrets:**

| Secret | Required | Description |
| --- | --- | --- |
| `PIXELDRAIN_API_KEY` | Yes | Pixeldrain API key for uploading the finished ROM |
| `PI_KEYBOX_XML_B64` | No | Base64-encoded `keybox.xml` decoded to a `chmod 600` temp file (removed on exit) |

**Workflow inputs:**

| Input | Default | Description |
| --- | --- | --- |
| `base_rom_url` | *(required)* | Base RMX3300/RMX3301 ROM URL or share link |
| `port_rom_url` | *(required)* | Donor ColorOS/OOS 16–17 ROM URL or share link |
| `second_port_rom_url` | `""` | Optional second donor ROM URL |
| `port_parts` | `""` | Override ported partitions (empty keeps `port.toml` defaults) |
| `runner` | `ubuntu-24.04` | `ubuntu-24.04` or `self-hosted` |
| `pack_method` | `ota` | `ota`, `fastboot`, or `dsu` |
| `ota_pre_device` | `RED8ACL1` | OTA metadata `pre-device` assertion |
| `kernel_release_tag` | `latest` | Kernel release tag (`latest`, tag, or `local`) |
| `enable_play_integrity_preset` | `true` | Bundle `susfs4ksu` + `ReZygisk` + `PlayIntegrityFork` |
| `teesim_payload_url` | `""` | Optional TEESimulator payload URL |

## Local Development & Testing

Build the Rust toolset and run both test suites locally:

```bash
# Python syntax check & unit tests
python3 -m compileall -q porter tests
python3 -m unittest discover -s tests -v

# Rust workspace tests & release build
(cd tools-rust && cargo test --workspace)
cargo build --release --manifest-path tools-rust/Cargo.toml
install -m 0755 tools-rust/target/release/coloros-tools bin/linux-x86_64/coloros-tools
```
