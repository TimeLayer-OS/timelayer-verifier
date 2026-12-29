# TimeLayer Verifier

[Italiano](README.it.md) · [Русский](README.ru.md)

## Check a ZIP in a browser

1. [Open the example](https://timelayer-os.com/downloads/verify.html?lang=en#example) and select **Verify example**. The signatures should verify and the file should match.
2. Select **Add a newline and compare**. This changes a copy in memory by one byte (LF). The comparison should fail even though the receipt signatures remain valid.
3. Choose **Save for offline use**. Open the saved HTML in a browser with JavaScript, WebAssembly and ZIP support. You can also download [web/verify.html](web/verify.html) from this repository and select EN.
4. To check your own receipt or task ZIP, select it and choose **Verify**. To compare a separate original, select that file too. An unchecked file has no confirmed match. The files stay on your device.

On Android, open **Files → Downloads → TimeLayer-Verify.html** and choose Chrome. The saved page includes the sample ZIP and original. If the file picker offers a camera, you can decline camera access and choose the downloaded file. On iPhone, run the example in Safari before going offline and keep the tab open. A static preview in Files may not run the verifier.

For an updated offline copy, save the page again. The Rust tool below checks individual network responses. Use the HTML verifier for combined task ZIPs.

## Rust command line

`tl-net-verify` checks a saved receipt against the exact bytes of an action and the trust data you supply. Verification runs offline.

The sample expected.bin binds the SHA-256 digests of the four [audit files](example/audit). The sample receiver saved one report. After a lost reply, a lookup by the original request ID returned APPLIED. Compare request_id, sha256 and the file digests. The signatures authenticate the record bytes. Establishing the outcome itself requires an independent receiver record.

### Check the example

With Rust and Cargo installed, run these commands from the repository root. An offline build requires all locked dependencies in the local Cargo cache.

```sh
cargo build --release --locked -p tl-net-verify
sh verify-example.sh
```

The script uses `--wire` to check `example/receipt/response.txt` against `expected.bin`. It respects `CARGO_TARGET_DIR`. Expect `TL_NETWORK_VERIFIED` and exit 0. If the verifier returns `TL_NETWORK_REJECTED` and exit 1, the receipt is unconfirmed.

Three local processes produced this synthetic example. The files in `example/trust/` are for this demonstration only. The example establishes no independence between operators.

### Check your own receipt

Obtain the network ID and both pins through an independent trusted channel. Never take them from the receipt package. Each is a 64-character hexadecimal value. Supply the original action bytes and the unmodified single-line response as files.

```text
tl-net-verify --wire GENESIS NETWORK_HEX GENESIS_PIN ROSTER ROSTER_PIN ACTION RESPONSE [UPDATE ...]
```

Use the release binary under `target/release/` or your configured target directory. Supply the genesis policy, public roster and any authorized policy updates as files. List updates in order after the response.
