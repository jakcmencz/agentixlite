#!/usr/bin/env bash
set -euo pipefail

RULESET="${1:?Usage: nft-reconcile.sh RULESET}"
NFT="${NFT_BIN:-/usr/sbin/nft}"

if [[ ! -x "$NFT" ]]; then
    echo "nft executable not found: $NFT" >&2
    exit 1
fi

if [[ ! -r "$RULESET" ]]; then
    echo "nft ruleset is not readable: $RULESET" >&2
    exit 1
fi

# Inspect all tables first. An inspection error must never mean "table missing".
if ! table_listing=$("$NFT" list tables 2>&1); then
    echo "unable to inspect existing Agentix table: $table_listing" >&2
    exit 1
fi

# First install: only a successful listing that excludes Agentix reaches this branch.
if ! grep -Eq '^[[:space:]]*table[[:space:]]+inet[[:space:]]+agentix([[:space:]]|$)' <<< "$table_listing"; then
    echo "Agentix nftables table missing; installing complete ruleset."
    "$NFT" -c -f "$RULESET"
    "$NFT" -f "$RULESET"
    exit 0
fi

require_set() {
    local name="$1"
    local expected_type="$2"
    local output

    if ! output=$("$NFT" list set inet agentix "$name" 2>&1); then
        echo "Required Agentix set is missing or unreadable: $name: $output" >&2
        return 1
    fi

    if ! grep -Eq "type[[:space:]]+${expected_type}([[:space:];]|$)" <<< "$output"; then
        echo "Agentix set has unexpected type: $name" >&2
        return 1
    fi

    if ! grep -Eq 'flags[[:space:]]+.*timeout' <<< "$output"; then
        echo "Agentix set lacks timeout flag: $name" >&2
        return 1
    fi
}

validate_chain() {
    local name="$1"
    local hook="$2"
    local rule_v4="$3"
    local rule_v6="$4"
    local output
    local unexpected

    if ! output=$("$NFT" list chain inet agentix "$name" 2>&1); then
        echo "Required Agentix chain is missing or unreadable: $name: $output" >&2
        return 1
    fi

    if ! grep -Eq "type[[:space:]]+filter[[:space:]]+hook[[:space:]]+${hook}([[:space:]]|$)" <<< "$output"; then
        echo "Agentix chain has unexpected hook: $name (expected $hook)" >&2
        return 1
    fi

    if ! grep -Eq 'priority[[:space:]]+-200([;[:space:]]|$)' <<< "$output"; then
        echo "Agentix chain has unexpected priority: $name" >&2
        return 1
    fi

    if ! grep -Eq 'policy[[:space:]]+accept([;[:space:]]|$)' <<< "$output"; then
        echo "Agentix chain has unexpected policy: $name" >&2
        return 1
    fi

    # Never flush rules we cannot identify as Agentix-managed.
    unexpected="$(
        printf '%s\n' "$output" |
        awk -v a="$rule_v4" -v b="$rule_v6" '
            {
                line = $0
                sub(/#.*/, "", line)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)

                if (line == "" ||
                    line ~ /^table[[:space:]]/ ||
                    line ~ /^chain[[:space:]]/ ||
                    line == "{" || line == "}" ||
                    line ~ /^type[[:space:]]+filter[[:space:]]+hook[[:space:]]/) {
                    next
                }

                if (line != a && line != b) {
                    print line
                }
            }
        '
    )"

    if [[ -n "$unexpected" ]]; then
        echo "Refusing to replace $name: unmanaged rules detected:" >&2
        echo "$unexpected" >&2
        return 1
    fi
}

require_set blocked_ipv4 ipv4_addr
require_set blocked_ipv6 ipv6_addr

validate_chain \
    input_guard input \
    'ip saddr @blocked_ipv4 drop' \
    'ip6 saddr @blocked_ipv6 drop'

validate_chain \
    forward_guard forward \
    'ip saddr @blocked_ipv4 drop' \
    'ip6 saddr @blocked_ipv6 drop'

# Replace only the two validated Agentix-owned chains.
# The sets and their blocked IP elements remain untouched.
batch="$(mktemp "${TMPDIR:-/tmp}/agentix-nft.XXXXXX")"
trap 'rm -f "$batch"' EXIT

cat > "$batch" <<'NFT'
flush chain inet agentix input_guard
add rule inet agentix input_guard ip saddr @blocked_ipv4 drop
add rule inet agentix input_guard ip6 saddr @blocked_ipv6 drop

flush chain inet agentix forward_guard
add rule inet agentix forward_guard ip saddr @blocked_ipv4 drop
add rule inet agentix forward_guard ip6 saddr @blocked_ipv6 drop
NFT

echo "Validating Agentix nftables reconciliation."
"$NFT" -c -f "$batch"

echo "Applying Agentix nftables reconciliation."
"$NFT" -f "$batch"

echo "Agentix nftables reconciliation complete."
