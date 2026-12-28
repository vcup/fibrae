# Architecture decision records

Accepted decisions for fibrae. Bodies are immutable; a change is a new ADR or
a dated addendum.

- [ADR-0001](0001-workspace-and-quality.md): Workspace, extraction, and quality rules
- [ADR-0002](0002-generic-abi.md): Generic ABI identity and native hook symbols
- [ADR-0003](0003-format-neutral-config.md): Format-neutral configuration with optional lossless adapters
- [ADR-0004](0004-signed-distribution.md): Signed package distribution and trust boundaries
- [ADR-0005](0005-headless-manager.md): Headless manager ownership and lifecycle
- [ADR-0006](0006-supply-chain-and-release-gates.md): Supply-chain and release gates
- [ADR-0007](0007-composed-configuration-and-secrets.md): Composed configuration and the secret model (supersedes the redacted-scalar addendum of ADR-0003)
- [ADR-0008](0008-direct-operations-and-code-lifetime.md): Direct manager operations and provider-owned code lifetime (supersedes ADR-0005 and the activation/removal parts of ADR-0004)
- [ADR-0009](0009-multi-plugin-manifest.md): Multi-plugin manifest v2 and removed capability model (supersedes the manifest shape of ADR-0004)
- [ADR-0010](0010-provider-entry-abi-and-loader.md): Versioned provider entry ABI and the loader/manager split (supplements ADR-0002)
- [ADR-0011](0011-optional-watcher.md): Optional OS watcher and configuration session
