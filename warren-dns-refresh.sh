#!/usr/bin/env bash
# Refresh the Warren DNS content-block RPZ zones from the upstream sources.
#
# For each category in rpz-sources.conf: fetch every source, normalize to
# bare domains (normalize-to-rpz.awk), dedupe, wrap into an RPZ zone, and
# atomically replace /var/lib/knot-resolver/rpz/<category>.rpz. kresd reloads
# each zone in place (policy.rpz watch=true), so no restart is needed.
#
# On the exits the s6 warren-dns-refresh service runs this once at boot and
# then every 6 hours. Safe to run by hand. Best-effort per source: a single
# failed download is logged and skipped: the category keeps its other sources
# rather than going empty.
#
# No-log: this script handles only public blocklist data; it never touches
# user queries. On the exits it runs as its own `warren-rpz` account.
set -euo pipefail
# One collation for sort and comm, whatever the caller's locale.
export LC_ALL=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCES="${WARREN_DNS_SOURCES:-${HERE}/rpz-sources.conf}"
AWK_NORM="${WARREN_DNS_AWK:-${HERE}/normalize-to-rpz.awk}"
OUT_DIR="${WARREN_DNS_RPZ_DIR:-/var/lib/knot-resolver/rpz}"
CATEGORIES="ads trackers malware adult gambling social"
# Serial for the SOA: callers may pass a deterministic value; default to a
# fixed placeholder (kresd reloads on content change, not serial bump).
SERIAL="${WARREN_DNS_SERIAL:-1}"
# A category whose new list is under this share of the zone it replaces is
# kept as it was: a source answering a maintenance page or a moved notice with
# 200 would otherwise empty the category fleet-wide.
MIN_KEEP_PERCENT="${WARREN_DNS_MIN_KEEP_PERCENT:-50}"
# Names no list may block, whatever a third party publishes: Warren's own
# domains, and shared hosting suffixes whose apex block would take a whole
# platform down (the zone blocks every listed name AND its subdomains).
PROTECTED_DOMAINS="warrenbrowse.com warren.ro nimbusmetrics.net
co.uk org.uk ac.uk gov.uk com.au net.au co.jp co.nz com.br com.cn
github.io githubusercontent.com gitlab.io pages.dev workers.dev
amazonaws.com cloudfront.net azurewebsites.net azureedge.net
blogspot.com appspot.com googleusercontent.com herokuapp.com
netlify.app vercel.app fastly.net akamaized.net"

log() { echo "warren-dns-refresh: $*" >&2; }

fetch() {
    # $1 = url (http(s):// or file://<relative-to-SOURCES-dir>)
    local url="$1"
    case "$url" in
        file://*)
            cat "${HERE}/${url#file://}"
            ;;
        *)
            # HTTPS only, redirects included, and a size bound.
            curl -fsSL --proto '=https' --proto-redir '=https' \
                --max-filesize 104857600 --max-time 60 --retry 2 "$url"
            ;;
    esac
}

# Emit a valid RPZ zone wrapping the deduped domain list on stdin.
# Each domain blocks the apex and all subdomains (CNAME . = NXDOMAIN).
wrap_rpz() {
    # $TTL is RPZ zone-file syntax, not a shell expansion.
    # shellcheck disable=SC2016
    printf '$TTL 1H\n'
    printf '@ SOA localhost. root.localhost. (%s 1H 15M 30D 2H)\n' "$SERIAL"
    printf '  NS localhost.\n'
    # apex + wildcard for every domain
    awk '{ printf "%s CNAME .\n*.%s CNAME .\n", $0, $0 }'
}

mkdir -p "$OUT_DIR"
# Build inside the destination filesystem: mktemp's default /tmp can be a
# different mount, where mv degrades to copy+unlink and kresd (watch=true)
# could read a half-written zone.
tmp_root="$(mktemp -d "${OUT_DIR}/.refresh.XXXXXX")"
trap 'rm -rf "$tmp_root"' EXIT

total=0
for cat in $CATEGORIES; do
    domains="${tmp_root}/${cat}.domains"
    : >"$domains"
    nsrc=0
    while read -r c url; do
        [ "$c" = "$cat" ] || continue
        if raw="$(fetch "$url" 2>/dev/null)"; then
            printf '%s\n' "$raw" | awk -f "$AWK_NORM" >>"$domains" || true
            nsrc=$((nsrc + 1))
        else
            log "WARN: fetch failed for $cat: $url (skipped)"
        fi
    done < <(grep -vE '^[[:space:]]*(#|$)' "$SOURCES")

    if [ ! -s "$domains" ]; then
        log "WARN: $cat produced 0 domains from $nsrc source(s); keeping existing zone"
        continue
    fi

    sort -u "$domains" -o "$domains"
    printf '%s\n' "$PROTECTED_DOMAINS" | tr ' ' '\n' | grep -v '^$' | sort -u >"${tmp_root}/protected"
    comm -23 "$domains" "${tmp_root}/protected" >"${domains}.kept"
    mv -f "${domains}.kept" "$domains"
    count="$(wc -l <"$domains" | tr -d ' ')"
    out="${OUT_DIR}/${cat}.rpz"
    if [ -f "$out" ]; then
        # Two records (apex and wildcard) per listed name.
        previous=$(( $(grep -c ' CNAME \.$' "$out" || true) / 2 ))
        if [ "$previous" -gt 0 ] && [ $((count * 100)) -lt $((previous * MIN_KEEP_PERCENT)) ]; then
            log "WARN: $cat shrank from $previous to $count domains; keeping existing zone"
            continue
        fi
    fi
    tmp_out="${tmp_root}/${cat}.rpz"
    wrap_rpz <"$domains" >"$tmp_out"
    # kresd runs under another account than this script and only reads.
    chmod 0644 "$tmp_out"
    # Atomic replace so kresd never reads a half-written zone.
    mv -f "$tmp_out" "$out"
    log "$cat: $count domains from $nsrc source(s) -> $out"
    total=$((total + count))
done

log "done: $total total blocked domains across categories"

# Ask kresd to reload (no-op if watch=true already picked it up; harmless if
# kresd is down). Best-effort.
if command -v kresc >/dev/null 2>&1; then
    echo 'cache.clear()' | kresc 2>/dev/null || true
fi
