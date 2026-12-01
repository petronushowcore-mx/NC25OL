# Spectrum candidate release on Linux aarch64 and Windows ARM64

Ledger used Spectrum commit `851e51b9b8e824ca90c62d7dc563e71ec7e2e26f` and Delta E commit `2880f0bec485b187bf8fa068699aa83cf270a5b6`. The staged checkout bound 13 layers.

The Ubuntu 24.04 aarch64 run on NVIDIA N1X verified the observation and committed the demonstration release with synthetic owner authority. The ZIP contains 695 source files, including the six Witness Routes files. The manifest records 25 excluded files. The received ZIP is 2,447,487 bytes against the 8,388,608-byte limit.

The first write attempt was refused with `DECLARATION_NOT_ACTIVE`. After activation, recovery returned the same receipt with one target document and one target receipt (`SAME_RECEIPT_ONE_EFFECT`).

ZIP SHA-256 `003d76ea3e5c770283dff122b92c92ec788a787c1df764fca1cdc2260be6dfaa`.

Windows ARM64 completed the same end-to-end scenario in 230.6 seconds using the default 300-second launcher timeout. Its archive contains the same 695 source files byte for byte. The platform receipts record different observation and manifest bytes.

Machine-readable results for [Linux aarch64](result-v3.json) and [Windows ARM64](result-v3-windows-arm64.json).
