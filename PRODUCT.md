# Omni Cache Proxy
<!-- impeccable:product-schema 1 -->

## Platform
web

## Users
CI and platform operators managing a shared cache, and developers connecting package clients.

## Product Purpose
Help teams fetch software through a proxy, understand what is actually cached, and configure clients correctly. Open the live inventory immediately. Anyone with network access to the private admin listener can browse read-only data and copy client settings.

## Operating Context
The admin port is separate from the data plane. A deployment can have multiple replicas sharing an S3 ledger. Request counters and manual refresh jobs belong to an individual replica.

## Capabilities and Constraints
React, TypeScript and Vite+ ship inside a Rust binary via rust-embed. The console provides guided client configuration, live command previews, inspection of cached content, packages and versions, and authorized refresh and garbage collection. Deployment configuration remains outside the browser. Preserve the protocol-specific rules, credential separation and client integrity checks.

## Evidence on Hand
The supported upstreams and routes are represented in config.example.toml. The authoritative sources for production data are the admin API, shared cache ledger and runtime counters.

## Product Principles
- Help people connect their own client without guessing which settings to change.
- Distinguish replica-local counters from shared cache observations. Show actual empty states and failures.
- Make permissions, side effects and incomplete data clear.

## Accessibility & Inclusion
Provide English and Simplified Chinese throughout. Keep native commands, protocol names and file paths intact.
