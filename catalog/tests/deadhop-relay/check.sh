#!/usr/bin/env bash
# The relay answers NIP-11 as deadhop relay, in whitelist mode, with AUTH.
set -euo pipefail
addr="$1"
nip11="$(curl -sf -m 10 -H 'Accept: application/nostr+json' "http://$addr/")"
echo "$nip11" | jq -e '.software == "https://github.com/deadhop/relay"' >/dev/null \
    || { echo "NIP-11 does not name deadhop relay"; exit 1; }
echo "$nip11" | jq -e '.limitation.restricted_writes == true' >/dev/null \
    || { echo "writes are not restricted: the relay is not in whitelist mode"; exit 1; }
echo "$nip11" | jq -e '.supported_nips | index(42)' >/dev/null \
    || { echo "NIP-11 does not list NIP-42"; exit 1; }
echo "deadhop relay $(echo "$nip11" | jq -r .version): whitelist mode, NIP-42"
