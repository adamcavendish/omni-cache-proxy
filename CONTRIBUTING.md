# Contributing to Omni Cache Proxy

Start with [local development](docs/DEVELOPMENT.md#develop-locally) and the
[component map](AGENTS.md#find-the-owner). Follow the [Rust](contributing/rust-coding-standards.md)
or [console](contributing/console-coding-standards.md) coding standards for
the code you change.

## Before opening a pull request

- Explain the behavior a client or operator will observe. For a new resource,
  specify which requests may share an entry and how a client verifies it.
- Check the design against the standards even when a nearby implementation
  takes a different approach. For Rust, trace who owns each value and how
  failures propagate through `OmniCacheProxyError`.
- Add a test that distinguishes the new behavior from the old one. Include
  the failure path when a change affects trust, storage or recovery.
  For shared storage behavior, run the same scenario in memory and on RustFS.
- Update the affected client instructions, API contract, examples and
  deployment notes together with the change.
- Run the focused tests and `just ci`. Check the [verification guide](.agents/verification.md)
  for tests that need a live service or a release build. Record test
  results, relevant measurements or screenshots, and any untested cases.
  Remove credentials and private deployment details from shared evidence.
