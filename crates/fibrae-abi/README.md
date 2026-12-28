# fibrae-abi

Dependency-free artifact identity, ABI descriptor validation, generic values,
and the versioned provider entry ABI. Consumer ABIs keep their frozen layouts
and domain interfaces.

## Generic values

`GenericValue` is the format-neutral configuration value crossing the
provider ABI: null, bool, integer, float, string, sequence, and ordered
mapping. `encode_generic` and `decode_generic` implement the canonical
length-prefixed wire format; malformed input is an `AbiError::InvalidValue`.

## Provider entry ABI

`ProviderEntryV1` is a `repr(C)` function table for `load`, `configure`,
`reload`, `observe`, `release`, and `free_string`, with `PROVIDER_ENTRY_VERSION`
and a size header. An artifact exposes one entry symbol per provider; the
manifest names that symbol and `ProviderEntryFn` returns the static
descriptor. Provider and runtime instance handles are opaque. The loader
checks the version and size before calling any function pointer.

`ProviderObservationV1` carries the provider-defined state string and the
`OBSERVATION_*` flags: new code ready, old code ready, failed,
restart-required, and recovery-required. `AbiString` and `ByteSlice` are
borrowed byte views; `STATUS_OK` and `STATUS_ERROR` are the status returns.
