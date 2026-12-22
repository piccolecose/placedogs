# Agent notes

Rust (edition 2021, actix-web) service that returns resized dog photos as PNG, like a placeholder image API.
Cargo only (`Cargo.lock`). CI uses stable Rust. No `mise.toml`.

## Commands

- Run: `cargo run` (listens on `0.0.0.0:8033`), then `curl http://localhost:8033/300/300 -o image.png`
- Test: `cargo test --locked`; one test: `cargo test --locked <name>`
- Coverage (what CI runs): `cargo cov`, an alias in `.cargo/config.toml` that needs `cargo install cargo-llvm-cov`
- Lint: `cargo clippy --all-targets --locked -- -D warnings`
- Format: `cargo fmt`; check with `cargo fmt --check`
- Build: `cargo build --release`, or `podman build -t placedog .`

## Rules

- PR titles must be conventional commits. The `PR title` check enforces it. There is no release-please and no version bumping.
- Merging to `main` builds the image and pushes `ghcr.io/<repo>:latest` and a `sha-<long sha>` tag. PRs build the image but do not push.
- Coverage must stay at or above 75% lines. Raise the threshold in `.cargo/config.toml` when coverage goes up. Never lower it to get a PR through.
- `main` requires the checks `test`, `lint` and `betterleaks` to pass. `betterleaks` fails on any finding.
- Image files are `images/<n>.jpeg` and resized output is cached under `./.cache/<n>/<w>/<h>` relative to the working directory. The Dockerfile copies `images/` and `static/` into the runtime image.
- `cargo clippy` warns that `num_cpus` is an unused dependency. Do not treat the warning as a regression.
- `PlaceDog/` is a Bruno API collection, not the crate. Its `Cargo.toml` is not used by the build.
- Semgrep runs on every PR but never fails the build.

## Layout

- `src/main.rs`: server, routes, resizing, cache, metrics. `src/tests.rs`: unit tests
- `images/`: source dog photos. `static/`: HTML, CSS and `robots.txt` served by the app
- `Dockerfile`: cargo-chef build, Debian slim runtime on port 8033 with a `/health` check
- `docs/ci.md`: CI and coverage notes
