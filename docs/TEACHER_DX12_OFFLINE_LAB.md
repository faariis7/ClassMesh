# Experimental Teacher DX12 offline renderer

The opt-in `experimental-teacher-dx12` feature is not a release feature. Existing
offline and authenticated live entrypoints retain Glow; no automatic renderer
fallback or live authorization change is introduced.

Build on native Windows x64 using the locked dependencies:

```powershell
cargo test --locked -p classmesh-teacher --features experimental-teacher-dx12
cargo build --locked --release --target x86_64-pc-windows-msvc -p classmesh-teacher --bin classmesh-teacher-ui --features experimental-teacher-dx12
```

Use only the separate unsigned diagnostic artifact, check its exact source,
CI run/attempt and executable and receipt SHA-256 against the successful CI log.
Do not install it as a Service, replace an installed Teacher, or grant trust.
From an ordinary interactive Windows session run the verified executable with
`--offline-dx12`. A successful window requires a DX12 CPU adapter compatible
with the surface; the selection fails if one is absent. Close the window
after testing. The default build must reject this flag with exit 2.

Record the renderer from stderr, responsive window, resource observations,
and cleanup. A short offline window smoke proves neither visual acceptance,
hardware video acceleration, authenticated IPC, enrollment, live control,
nor production/merge qualification. No installer or protected runtime
change is part of this experiment.
