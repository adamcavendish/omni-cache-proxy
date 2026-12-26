default:
    @just --list

# ---------- Rust ----------

build:
    cargo build

fmt-check:
    cargo fmt --all -- --check

fmt:
    cargo fmt --all

clippy:
    cargo clippy --all-targets -- -D warnings

test:
    cargo test

probe-aioduct:
    cargo test --test integration aioduct_probe -- --nocapture

probe-rustfs:
    cargo test --test integration rustfs_probe -- --ignored --nocapture --test-threads=1

test-rustfs:
    cargo test --test integration -- --include-ignored --test-threads=1

check-tla tla2tools_jar:
    cd specs/tla && java -XX:+UseParallelGC -cp "{{tla2tools_jar}}" tlc2.TLC -cleanup -workers auto -config ShardCacheLedger_Hardened.cfg ShardCacheLedger.tla

# ---------- Frontend (Vite+) ----------

ui-install:
    cd apps/admin && vp install

ui-check:
    cd apps/admin && vp check

ui-test:
    cd apps/admin && vp test --run

ui-build:
    cd apps/admin && vp build

ui-dev:
    cd apps/admin && vp dev

# ---------- Release & CI ----------

ci: fmt-check clippy test ui-check ui-test ui-build

release-build: ui-build
    cargo build --release
