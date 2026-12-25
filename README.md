# TimeLayer Verifier

[По-русски](README.ru.md)

`tl-net-verify` checks a saved receipt against the exact bytes of an action and the trust data you supply. Verification runs offline.

The sample expected.bin binds the SHA-256 digests of the four [audit files](example/audit). The sample receiver saved one report. After a lost reply, a lookup by the original request ID returned APPLIED. Compare request_id, sha256 and the file digests. The signatures authenticate the record bytes. Establishing the outcome itself requires an independent receiver record.

## Check the example

With Rust and Cargo installed, run these commands from the repository root. An offline build requires all locked dependencies in the local Cargo cache.

```sh
cargo build --release --locked -p tl-net-verify
sh verify-example.sh
```

The script uses `--wire` to check `example/receipt/response.txt` against `expected.bin`. It respects `CARGO_TARGET_DIR`. Expect `TL_NETWORK_VERIFIED` and exit 0. If the verifier returns `TL_NETWORK_REJECTED` and exit 1, the receipt is unconfirmed.

Three local processes produced this synthetic example. The files in `example/trust/` are for this demonstration only. The example establishes no independence between operators.

## Check your own receipt

Obtain the network ID and both pins through an independent trusted channel. Never take them from the receipt package. Each is a 64-character hexadecimal value. Supply the original action bytes and the unmodified single-line response as files.

```text
tl-net-verify --wire GENESIS NETWORK_HEX GENESIS_PIN ROSTER ROSTER_PIN ACTION RESPONSE [UPDATE ...]
```

Use the release binary under `target/release/` or your configured target directory. Supply the genesis policy, public roster and any authorized policy updates as files. List updates in order after the response.
