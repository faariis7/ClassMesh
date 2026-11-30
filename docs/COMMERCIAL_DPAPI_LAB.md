# Core Windows synthetic DPAPI adapter

Windows-only library API, CurrentUser scope, no UI, fixed synthetic domain entropy plus bounded device scope, input/output limits, zeroizing plaintext copies and LocalFree-owned output. No Service integration, files, production keys, privileged changes, durable reference or TPM claims. DPAPI alone does not reject an authentic old ciphertext.

RED in VM1 Rust 1.99 isolated temporary crate with exact test source and same windows-sys 0.61.2 and zeroize dependencies: unresolved module (PID 86278). GREEN exact module and test copied into isolated temp crate on VM1: real CryptProtectData/CryptUnprotectData positive, wrong scope, tamper, bounds, and old authentic ciphertext still decrypts; native Clippy -D warnings and test passed PID 86350, temp directory removed in finally. Full workspace verification on Mac separate; Windows exact-head hosted integration and independent security review still required. Never call this module in production.
