# Stack

## Used

| Tool | Why |
|---|---|
| Rust, edition 2024, `rust-version` 1.88 | One toolchain for build, test, docs and format. |
| Cargo and `Cargo.lock` | Dependency management; the README commands build with `--locked`. |
| Standard library | The only runtime dependency. |
| proptest 1.x (dev-dependency) | Property tests in `tests/decode.rs`. |
| rustfmt and clippy | Formatting and linting; the README runs clippy with `-D warnings`. |

## Discarded

| Tool | Why not |
|---|---|
| libpcap | A C dependency; reading captures in pure Rust is the purpose of the crate. |
| Additional runtime crates | None are used; the crate keeps an empty runtime dependency list. |
