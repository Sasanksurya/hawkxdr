#!/usr/bin/env bash
# The security scans, the same for `make security` and for CI.
#
#   security/scan.sh all|secrets|sast|deps   scan, then run deploy/security_gate.py
#   security/scan.sh gitleaks REPO           the secret scan of one repository, JSON on stdout
#
# Scanners only ever see an export of what git holds (tracked and staged files, and the history),
# never the working folder, so none can read a .env file. They get no network and no Docker
# socket; only Trivy's database download uses the network. The only things a scanner can write to
# are the throwaway copy of the history and Trivy's database cache. Reports are written to
# .security/reports.
set -euo pipefail

ROOT=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
OUT="$ROOT/.security"
WORK="$OUT/work"
SRC="$WORK/src"
HISTORY="$WORK/history.git"
REPORTS="$OUT/reports"
TRIVY_CACHE=hawkxdr-trivy-cache
AS_ME=(--user "$(id -u):$(id -g)" -e HOME=/tmp)

fail() {
    echo "security scan: $*" >&2
    exit 1
}

image() {
    local ref
    ref=$(awk -v name="  $1:" '$0 == name {found = 1; next} found && $1 == "image:" {print $2; exit}' \
        "$ROOT/security/compose.yml")
    [ -n "$ref" ] || fail "no image for $1 in security/compose.yml"
    echo "$ref"
}

pull() {
    local ref=$1 attempt
    docker image inspect "$ref" >/dev/null 2>&1 && return 0
    for attempt in 1 2 3; do
        docker pull --quiet "$ref" >/dev/null && return 0
        sleep $((attempt * 10))
    done
    fail "could not pull $ref"
}

# Waits for every background job; fails if any of them failed.
wait_all() {
    local pid failed=0
    for pid in "$@"; do
        wait "$pid" || failed=1
    done
    [ "$failed" -eq 0 ] || fail "a scanner did not finish; see the logs in $REPORTS"
}

# $1 is a git directory, which git writes temporary objects into: give it a throwaway copy.
# Without --diff-merges=remerge, git shows nothing for a merge commit, so a secret typed while
# resolving a conflict would never be seen.
gitleaks_scan() {
    docker run --rm --network none "${AS_ME[@]}" -v "$1:/repo" "$(image gitleaks)" \
        git --redact=100 --ignore-gitleaks-allow --no-banner --report-format json \
        --report-path - --exit-code 0 "--log-opts=--all --diff-merges=remerge" /repo
}

prepare() {
    local tracked
    # A tracked .env would be copied into the export. Refuse, without reading it.
    tracked=$(git -C "$ROOT" ls-files | grep -E '(^|/)\.env($|\.)' | grep -v '\.env\.example$' || true)
    [ -z "$tracked" ] || fail "git tracks a .env file; remove it from git: $tracked"
    git -C "$ROOT" diff --quiet || echo "note: unstaged changes are NOT scanned (git add them)"

    rm -rf "$OUT"
    mkdir -p "$SRC" "$REPORTS" "$WORK/img"
    git -C "$ROOT" checkout-index --all --prefix="$SRC/"
    # Semgrep skips some folders unless this file says otherwise, and obeys one in any folder.
    # Nothing is skipped silently.
    find "$SRC" -name .semgrepignore -delete
    : >"$SRC/.semgrepignore"
}

# What is staged but not committed, as one more commit of the throwaway copy, so that it is read
# too. Nothing is written to the real repository.
add_staged() {
    local copy=(git --git-dir="$HISTORY" --work-tree="$SRC"
        -c user.name=scan -c user.email=scan@example.invalid -c commit.gpgsign=false)
    git -C "$ROOT" diff --cached --quiet && return 0
    "${copy[@]}" symbolic-ref HEAD refs/heads/scan-head
    "${copy[@]}" read-tree scan-head
    "${copy[@]}" add --all --force
    "${copy[@]}" commit --quiet -m "staged, not committed"
    echo "note: staged changes are scanned as one more commit"
}

scan_secrets() {
    [ "$(git -C "$ROOT" rev-parse --is-shallow-repository)" = false ] ||
        fail "the clone is shallow, so the history cannot be scanned (fetch-depth: 0)"
    pull "$(image gitleaks)"
    git init --quiet --bare "$HISTORY"
    git -C "$HISTORY" fetch --quiet "$ROOT" \
        '+HEAD:refs/heads/scan-head' '+refs/heads/*:refs/heads/*' \
        '+refs/remotes/*:refs/remotes/*' '+refs/tags/*:refs/tags/*'
    add_staged
    gitleaks_scan "$HISTORY" >"$REPORTS/gitleaks.json" 2>"$REPORTS/gitleaks.log" ||
        fail "gitleaks did not finish: $(tail -n 3 "$REPORTS/gitleaks.log")"
    grep -q 'commits scanned' "$REPORTS/gitleaks.log" || fail "gitleaks scanned no commits"
    if grep -q ' ERR ' "$REPORTS/gitleaks.log"; then
        fail "gitleaks reported an error: see $REPORTS/gitleaks.log"
    fi
    echo "secrets: $(grep -o '[0-9]* commits scanned' "$REPORTS/gitleaks.log")"
}

semgrep_run() {
    docker run --rm --network none "${AS_ME[@]}" -v "$SRC:/src:ro" -w /src "$(image semgrep)" \
        semgrep "$@" --metrics=off --disable-version-check
}

scan_sast() {
    pull "$(image semgrep)"
    # The project's own rules are tested first: a broken rule would find nothing.
    semgrep_run --test --config security/semgrep/project security/semgrep/project-tests \
        >"$REPORTS/semgrep-test.log" 2>&1 ||
        fail "the project's Semgrep rules fail their tests: $(cat "$REPORTS/semgrep-test.log")"
    semgrep_run scan --disable-nosem --max-target-bytes 0 --timeout 60 --json \
        --config security/semgrep/gitlab --config security/semgrep/project \
        backend/src sdk simulator console/src deploy/docker-compose.yml security/compose.yml \
        >"$REPORTS/semgrep.json" 2>"$REPORTS/semgrep.log" ||
        fail "semgrep did not finish: see $REPORTS/semgrep.log"
}

trivy_run() {
    # $1 is the network: "none" for every scan.
    local network=$1
    shift
    docker run --rm --network "$network" -v "$TRIVY_CACHE:/cache" -v "$SRC:/src:ro" \
        -v "$WORK/img:/img:ro" "$(image trivy)" "$@" \
        --cache-dir /cache --disable-telemetry --skip-version-check --ignorefile /dev/null
}

syft_run() {
    docker run --rm --network none -e SYFT_CHECK_FOR_APP_UPDATE=false -v "$WORK/img:/img:ro" \
        "$(image syft)" scan "docker-archive:/img/$1.tar" -q -o spdx-json
}

build() {
    docker build --pull --quiet -t "hawkxdr-scan-$1:local" "$SRC/$2" >"$REPORTS/build-$1.log" 2>&1
    docker save "hawkxdr-scan-$1:local" -o "$WORK/img/$1.tar"
}

scan_deps() {
    local name
    local scan
    pull "$(image trivy)"
    pull "$(image syft)"
    # The two vulnerability databases: fetched fresh each time they are out of date.
    trivy_run bridge image --download-db-only --no-progress >"$REPORTS/trivy-db.log" 2>&1 ||
        fail "the vulnerability database could not be downloaded: see $REPORTS/trivy-db.log"
    trivy_run bridge image --download-java-db-only --no-progress >>"$REPORTS/trivy-db.log" 2>&1 ||
        fail "the Java database could not be downloaded: see $REPORTS/trivy-db.log"

    build api backend &
    local api=$!
    build console console &
    wait_all "$api" $!

    scan=(--cache-backend memory --no-progress --skip-db-update --skip-java-db-update
        --offline-scan --scanners vuln --format json)
    trivy_run none fs "${scan[@]}" --include-dev-deps /src \
        >"$REPORTS/trivy-deps.json" 2>"$REPORTS/trivy-deps.log" &
    local deps=$!
    trivy_run none config --cache-backend memory --skip-check-update --format json /src \
        >"$REPORTS/trivy-config.json" 2>"$REPORTS/trivy-config.log" &
    wait_all "$deps" $!

    for name in api console; do
        trivy_run none image "${scan[@]}" --input "/img/$name.tar" \
            >"$REPORTS/trivy-image-$name.json" 2>"$REPORTS/trivy-image-$name.log" &
        local trivy=$!
        syft_run "$name" >"$REPORTS/sbom-$name.spdx.json" 2>"$REPORTS/sbom-$name.log" &
        wait_all "$trivy" $!
    done
}

gate() {
    python3 "$ROOT/deploy/security_gate.py" --reports "$REPORTS" --source "$SRC" \
        --history "$HISTORY" --ignores "$SRC/security/ignores.toml" --scan "$@"
}

case "${1:-}" in
gitleaks)
    gitleaks_scan "$2"
    ;;
secrets | sast | deps)
    prepare
    "scan_$1"
    gate "$1"
    ;;
all)
    prepare
    scan_secrets
    scan_sast
    scan_deps
    gate secrets sast deps
    ;;
*)
    fail "usage: security/scan.sh all|secrets|sast|deps"
    ;;
esac
