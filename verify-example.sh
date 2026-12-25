#!/bin/sh
set -eu

if [ "$#" -ne 0 ]; then
    echo "Usage: sh verify-example.sh (bundled example only)" >&2
    exit 2
fi

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
target=${CARGO_TARGET_DIR:-"$root/target"}
trust="$root/example/trust"
receipt="$root/example/receipt"

# These trust inputs apply only to the synthetic example.
network=$(cat "$trust/network.hex")
genesis_pin=$(cat "$trust/genesis_pin.hex")
roster_pin=$(cat "$trust/pin.hex")

exec "$target/release/tl-net-verify" --wire \
    "$trust/genesis.bin" "$network" "$genesis_pin" \
    "$trust/pq.roster" "$roster_pin" \
    "$receipt/expected.bin" "$receipt/response.txt"
