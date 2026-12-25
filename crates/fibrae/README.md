# fibrae

Generic, consumer-agnostic plugin kernel.

The kernel implements the spatiotemporal composability model of the Cordis
paper: typed keys, realms and interception metadata, reversible effects with
inverse accumulators, fibers with target and committed views, the relied-upon
guard, a synchronous driver, events, an executor seam, and diagnostics.

The kernel is consumer-agnostic. It has no dependency on any domain crate, on
KDL, on native loading, or on an async runtime. It knows only keys, realms,
providers, fibers, and effects.

## Build and test

```bash
cargo test -p fibrae --offline
```

See the crate documentation (`cargo doc -p fibrae --open`) for design context.
