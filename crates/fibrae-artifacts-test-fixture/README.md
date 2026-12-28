# fibrae-artifacts-test-fixture

Native multi-plugin artifact fixture for fibrae-artifacts code-handle tests and
the manager example.

Test-only cdylib fixture loaded through the native artifact host. It exports
`fibrae_artifact_init` and `fibrae_artifact_deinit` plus three versioned
provider entries: `fibrae_provider_v1_alpha` (singleton),
`fibrae_provider_v1_beta` (dictionary), and `fibrae_provider_v1_gamma`
(array). Providers decode `GenericValue` configuration and interpret behavior
fields for reload, configure, release, restart, and readiness thresholds.
Not part of the product binary; `cargo test -p fibrae-artifacts` builds it as
a workspace member.
