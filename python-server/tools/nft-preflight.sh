#!/bin/sh
set -eu

NFT=/usr/sbin/nft
RULESET=/etc/agentix/agentix.nft

if ! "$NFT" list table inet agentix >/dev/null 2>&1; then
    "$NFT" -c -f "$RULESET"
    "$NFT" -f "$RULESET"
fi

"$NFT" list table inet agentix >/dev/null
"$NFT" list set inet agentix blocked_ipv4 >/dev/null
"$NFT" list set inet agentix blocked_ipv6 >/dev/null
"$NFT" list chain inet agentix input_guard >/dev/null
"$NFT" list chain inet agentix forward_guard >/dev/null
