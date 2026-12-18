#!/bin/bash
# update.sh - bpftune fork updater (atomic, single-file)
#
# Updates the bpftune .deb + Go dashboard collector from GitHub Releases.
#
# Usage:
#   sudo bash update.sh                   # check + upgrade .deb and dashboard
#   sudo bash update.sh --tuner-only       # only update .deb, skip dashboard
#   sudo bash update.sh --dashboard-only   # only update dashboard, skip .deb
#   sudo bash update.sh --clean-state      # also wipe tcp_conn_tuner.state before restart
#   sudo bash update.sh --help
#
# Idempotent: re-running when already up-to-date is a no-op.
# Always downloads from GitHub Releases (never /mnt/backup/).
# Bootstrap-safe: if /root/bpftune doesn't exist, clones it from GitHub.
# Force-push-safe: uses `git fetch + git reset --hard` instead of `git pull --rebase`
#                  so a force-push on the remote dashboard branch doesn't break updates.
#
# Remote one-shot (matches README):
#   curl -fsSL https://raw.githubusercontent.com/cddeppe/bpftune-swap/main/update.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/cddeppe/bpftune-swap/main/update.sh | sudo bash -s -- --dashboard-only
#
#   NOTE: do NOT use `sudo bash <(curl ...)` process substitution -
#   sudo closes fd >= 3 by default, so /dev/fd/63 doesn't exist
#   inside the bash that sudo launches. The pipe form above is correct.
# Optional env overrides:
#   BPFTUNE_REPO=cddeppe/bpftune-swap   (default; for forks)
#   BPFTUNE_BRANCH=dashboard             (default; for forks using different branch name)

set -Eeuo pipefail

# ---------- Pretty output ----------
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
BOLD='\033[0;1m'
NC='\033[0m'

ok()    { printf "${GREEN}OK${NC} %s\n" "$1"; }
fail()  { printf "${RED}FAIL${NC} %s\n" "$1" >&2; exit 1; }
warn()  { printf "${YELLOW}!${NC} %s\n" "$1"; }
step()  { printf "\n${BOLD}== %s ==${NC}\n" "$1"; }

trap 'fail "Aborted at line $LINENO (exit code $?)"' ERR

# ---------- Parse args ----------
DO_TUNER=1
DO_DASHBOARD=1
FORCE_DOWNGRADE=0
CLEAN_STATE=0
SHOW_HELP=0

for arg in "$@"; do
    case "$arg" in
        --tuner-only)       DO_DASHBOARD=0 ;;
        --dashboard-only)   DO_TUNER=0 ;;
        --force-downgrade)  FORCE_DOWNGRADE=1 ;;
        --clean-state)      CLEAN_STATE=1 ;;
        --help|-h)          SHOW_HELP=1 ;;
        *)                  fail "Unknown flag: $arg (try --help)" ;;
    esac
done

if [ "$SHOW_HELP" = 1 ]; then
    awk 'NR==1,/^set -Eeuo pipefail$/' "$0" | sed '$d'
    exit 0
fi

# ---------- Pre-flight ----------
[ "$(id -u)" = "0" ] || fail "Run as root (use: sudo bash update.sh)"
command -v curl      >/dev/null || fail "curl not found"
command -v python3   >/dev/null || fail "python3 not found"
command -v systemctl >/dev/null || fail "systemctl not found"

ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m)
case "$ARCH" in
    amd64|x86_64)  ARCH=amd64 ;;
    arm64|aarch64) ARCH=arm64 ;;
    *) fail "Unsupported architecture: $ARCH" ;;
esac

REPO="${BPFTUNE_REPO:-cddeppe/bpftune-swap}"
BRANCH="${BPFTUNE_BRANCH:-dashboard}"
DASH_BIN=/opt/bpftune-dashboard/bin
SERVED=/var/lib/bpftune/history

CURRENT_VER=$(dpkg-query -W -f='${Version}' bpftune 2>/dev/null || echo "not-installed")
printf "${BOLD}=== bpftune fork updater ===${NC}\n"
printf "  repo:           %s\n" "$REPO"
printf "  arch:           %s\n" "$ARCH"
printf "  current tuner:  %s\n" "$CURRENT_VER"
printf "  update tuner:    %s\n" "$([ $DO_TUNER = 1 ] && echo yes || echo 'no (--dashboard-only)')"
printf "  update dashboard: %s\n" "$([ $DO_DASHBOARD = 1 ] && echo yes || echo 'no (--tuner-only)')"

# =====================================================================
# Helper: bootstrap /root/bpftune if missing.
# v0.9.104 fix: previous version SKIPPED the entire dashboard update
# if /root/bpftune/.git didn't exist. Now we clone it instead.
# =====================================================================
ensure_git_checkout() {
    if [ ! -d /root/bpftune/.git ]; then
        step "0. Bootstrap /root/bpftune (first run on this host)"
        if command -v git >/dev/null 2>&1; then
            printf "  cloning %s (branch %s)...\n" "$REPO" "$BRANCH"
            if git clone --branch "$BRANCH" --depth 1 \
                    "https://github.com/${REPO}" /root/bpftune; then
                ok "cloned to /root/bpftune"
            else
                # Branch may not exist on this fork's remote — try main.
                warn "branch $BRANCH not found, falling back to main"
                if git clone --depth 1 "https://github.com/${REPO}" /root/bpftune; then
                    ( cd /root/bpftune && git checkout "$BRANCH" 2>/dev/null || git checkout main 2>/dev/null || true )
                    ok "cloned to /root/bpftune"
                else
                    fail "git clone failed - check network and repo URL"
                fi
            fi
        else
            warn "git not installed - frontend files won't update (binary still will)"
            warn "install git with: apt-get install -y git"
            return 1
        fi
    fi
    return 0
}

# =====================================================================
# Helper: sync local dashboard checkout to remote tip without breaking
# on force-pushes. v0.9.104 fix: was `git pull --rebase --autostash`
# which DIES on force-push (because the local commits no longer exist
# on the remote). Switched to fetch + reset --hard origin/$BRANCH.
# =====================================================================
sync_dashboard_checkout() {
    [ -d /root/bpftune/.git ] || return 1
    cd /root/bpftune

    # Fetch latest refs from remote (does not touch working tree).
    if ! git fetch origin --prune 2>&1 | sed 's/^/  git: /'; then
        warn "git fetch failed - proceeding with existing checkout"
        return 0
    fi

    # Make sure we're on the right branch.
    current_branch=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "")
    if [ "$current_branch" != "$BRANCH" ]; then
        # Check if local branch exists; create tracking branch if not.
        if ! git rev-parse --verify "$BRANCH" >/dev/null 2>&1; then
            git checkout -B "$BRANCH" "origin/$BRANCH" 2>&1 | sed 's/^/  git: /' || true
        else
            git checkout "$BRANCH" 2>&1 | sed 's/^/  git: /' || true
        fi
    fi

    # Reset to remote tip. This is force-push-safe - if the remote was
    # force-pushed (e.g. v0.9.103 SQLite-disable was dropped), local
    # commits are discarded and we move to the new remote HEAD.
    # Stash any local changes first so user work isn't lost.
    if ! git diff --quiet 2>/dev/null || ! git diff --cached --quiet 2>/dev/null; then
        warn "local changes detected - stashing before reset"
        git stash 2>&1 | sed 's/^/  git: /' || true
    fi

    OLD_HASH=$(git rev-parse --short HEAD 2>/dev/null || echo "?")
    if ! git reset --hard "origin/$BRANCH" >/dev/null 2>&1; then
        warn "git reset --hard origin/$BRANCH failed - proceeding with current HEAD"
        return 0
    fi
    NEW_HASH=$(git rev-parse --short HEAD)
    if [ "$OLD_HASH" = "$NEW_HASH" ]; then
        ok "dashboard code already at latest ($NEW_HASH)"
    else
        ok "dashboard code updated: $OLD_HASH -> $NEW_HASH"
    fi
    return 0
}

# ---------- Step 1: tuner .deb ----------
if [ "$DO_TUNER" = 1 ]; then
    step "1. Check for newer bpftune .deb"

    NEW_VER=""
    DEB_TO_INSTALL=""

    printf "  checking GitHub releases for %s/%s...\n" "$REPO" "$ARCH"
    # v0.9.129 fix (2026-11-06): the old scan read only the newest 30
    # releases (per_page=30). This repo now has 100+ releases (dashboard
    # releases accumulate daily), so the v0.4.x tuner .deb releases fell out
    # of that window and the script reported "no .deb found" even though the
    # assets were never deleted. Scan ALL release pages now (up to 10 pages
    # of 100). Same matching rules as the v0.4.95 fix:
    #   - new: bpftune-custom-0.4.95-amd64.deb
    #   - old: bpftune_0.4.93_amd64.deb
    DEB_INFO=$(
        REPO="${REPO}" ARCH="${ARCH}" python3 <<'PYEOF' || true
import json, os, re, sys, urllib.request

repo = os.environ.get("REPO", "")
arch = os.environ.get("ARCH", "")
candidates = []
page = 1
while page <= 10:
    url = "https://api.github.com/repos/%s/releases?per_page=100&page=%d" % (repo, page)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "bpftune-update"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            releases = json.load(resp)
    except Exception:
        break
    if not isinstance(releases, list) or not releases:
        break
    for r in releases:
        for a in r.get("assets", []):
            name = a.get("name", "")
            dl = a.get("browser_download_url", "")
            if not dl:
                continue
            m = re.match(r"^bpftune-custom-([0-9.]+)-%s\.deb$" % arch, name)
            if not m:
                m = re.match(r"^bpftune_([0-9.]+)_%s\.deb$" % arch, name)
            if m:
                ver = m.group(1)
                candidates.append((tuple(int(x) for x in ver.split(".")), ver, dl))
    if len(releases) < 100:
        break
    page += 1

if not candidates:
    sys.exit(0)

# v0.4.107+ guard (2026-11-07): 0.4.107/0.4.108 are verifier-dead
# (tcp_conn_tuner.bpf.c: "BPF program is too large. Processed 1000001
# insn (limit 1000000)") and must never reach a host. Hard cap: the
# update path will not offer any tuner .deb above 0.4.106. Raising this
# is a deliberate one-line edit of MAX_VER - never done by publishing.
MAX_VER = (0, 4, 106)
skipped = [c for c in candidates if c[0] > MAX_VER]
if skipped:
    sys.stderr.write("guard: skipping newer tuner .deb %s - "
        "verifier-dead 0.4.107+ is capped at 0.4.106\n"
        % ", ".join(s[1] for s in skipped))
    candidates = [c for c in candidates if c[0] <= MAX_VER]
    if not candidates:
        sys.exit(0)

candidates.sort(key=lambda c: c[0], reverse=True)
best = candidates[0]
print(best[1] + " " + best[2])
PYEOF
    )

    if [ -n "$DEB_INFO" ]; then
        NEW_VER=$(printf "%s" "$DEB_INFO" | awk '{print $1}')
        URL=$(printf "%s" "$DEB_INFO" | awk '{print $2}')
        printf "  found GitHub release: %s\n" "$NEW_VER"
        printf "  downloading .deb...\n"
        curl -fsSL "$URL" -o /tmp/bpftune-"$ARCH".deb
        DEB_TO_INSTALL=/tmp/bpftune-"$ARCH".deb
    else
        warn "no .deb found in GitHub releases - skipping tuner update"
    fi

    if [ -n "$DEB_TO_INSTALL" ]; then
        if [ "$CURRENT_VER" = "not-installed" ]; then
            fail "bpftune is not installed. Run install.sh first."
        elif [ "$NEW_VER" = "$CURRENT_VER" ]; then
            ok "already at latest version ($CURRENT_VER) - skipping .deb install"
        elif dpkg --compare-versions "$NEW_VER" lt "$CURRENT_VER" 2>/dev/null; then
            warn "Found $NEW_VER but installed is $CURRENT_VER - this would be a DOWNGRADE"
            if [ "$FORCE_DOWNGRADE" = 1 ]; then
                ok "proceeding with downgrade (--force-downgrade)"
                printf "  downgrading: %s -> %s\n" "$CURRENT_VER" "$NEW_VER"
                systemctl stop bpftune 2>/dev/null || true
                [ "$CLEAN_STATE" = 1 ] && rm -f /var/lib/bpftune/tcp_conn_tuner.state
                dpkg -i "$DEB_TO_INSTALL" || fail "dpkg -i failed"
                systemctl restart bpftune
                sleep 1
                ok "bpftune downgraded to $(dpkg-query -W -f='${Version}' bpftune)"
            else
                fail "Refusing to downgrade $CURRENT_VER -> $NEW_VER without --force-downgrade"
            fi
        else
            printf "  upgrading: %s -> %s\n" "$CURRENT_VER" "$NEW_VER"
            systemctl stop bpftune 2>/dev/null || true
            [ "$CLEAN_STATE" = 1 ] && rm -f /var/lib/bpftune/tcp_conn_tuner.state
            dpkg -i "$DEB_TO_INSTALL" || fail "dpkg -i failed"
            systemctl restart bpftune
            sleep 1
            ok "bpftune upgraded to $(dpkg-query -W -f='${Version}' bpftune)"
        fi
    fi
fi

# Removed cloudflared auto-restart block — was restarting cloudflared on
# every update.sh run (even idempotent ones), causing unnecessary tunnel
# disruption. bpftune's ESTABLISHED handler fires on the next natural
# cloudflared reconnect on its own.

# ---------- Step 2: dashboard (Go collector) ----------
if [ "$DO_DASHBOARD" = 1 ]; then
    step "2. Update dashboard (Go collector + frontend)"

    # v0.9.104 fix: bootstrap /root/bpftune if missing (was: skip entire update)
    if ! ensure_git_checkout; then
        warn "/root/bpftune not available - only binary will be updated"
    fi

    # v0.9.104 fix: force-push-safe sync (was: git pull --rebase which
    # dies when remote was force-pushed, leaving hosts stuck on old code)
    if [ -d /root/bpftune/.git ]; then
        sync_dashboard_checkout
    fi

    DASH_BIN=/opt/bpftune-dashboard/bin
    SERVED=/var/lib/bpftune/history
    GO_BIN="$DASH_BIN/bpftune-collector-go"
    mkdir -p "$DASH_BIN" "$SERVED/data"

    # --- 2a. Find the GitHub release with the dashboard binary ---
    # v0.9.104 fix: explicitly initialize BIN_URL="" so the next
    # `if [ -n "${BIN_URL:-}" ]` check doesn't trip on set -u.
    BIN_URL=""
    DASH_TAG=""

    printf "  checking GitHub releases for bpftune-dashboard-%s...\n" "$ARCH"
    # v0.9.104 fix: distinguish "API call failed" from "release not found"
    # so we know whether to retry or fall back. Save API response to a temp
    # file so we can inspect it if parsing fails.
    API_TMP=$(mktemp /tmp/bpftune-releases.XXXXXX.json)
    API_HTTP=$(curl -sSL -w "%{http_code}" -o "$API_TMP" \
        "https://api.github.com/repos/${REPO}/releases?per_page=30" 2>/dev/null || echo 000)
    if [ "$API_HTTP" != "200" ]; then
        warn "GitHub API returned HTTP $API_HTTP (rate-limited? network down? cache lag?)"
        warn "if this is right after a fresh release, wait 2-5 min for CDN cache to refresh"
        rm -f "$API_TMP"
    else
        DASH_TAG=$(python3 -c "
import json, sys, re
try:
    with open('$API_TMP') as f:
        releases = json.load(f)
except Exception as e:
    sys.stderr.write(f'parse failed: {e}\n')
    sys.exit(0)
candidates = []
for r in releases:
    tag = r.get('tag_name', '')
    m = re.match(r'^v?(\d+\.\d+\.\d+)\$', tag.lstrip('v'))
    if not m:
        continue
    ver_tuple = tuple(int(x) for x in m.group(1).split('.'))
    for a in r.get('assets', []):
        if a.get('name') == 'bpftune-dashboard-${ARCH}':
            candidates.append((ver_tuple, r['tag_name']))
            break
if not candidates:
    # List what tags we DID see, for debugging
    tags = [r.get('tag_name','?') for r in releases[:5]]
    sys.stderr.write(f'no matching release. saw tags: {tags}\n')
    sys.exit(0)
candidates.sort(key=lambda c: c[0], reverse=True)
print(candidates[0][1])
" 2>&1 || true)
        rm -f "$API_TMP"
    fi

    if [ -n "$DASH_TAG" ]; then
        BIN_URL="https://github.com/${REPO}/releases/download/${DASH_TAG}/bpftune-dashboard-${ARCH}"
    fi

    # --- 2b. Download + swap binary (stop service first to avoid "Text file busy") ---
    BINARY_UPDATED=0
    if [ -n "$BIN_URL" ]; then
        printf "  downloading binary from %s\n" "$BIN_URL"
        if curl -fsSL "$BIN_URL" -o /tmp/bpftune-dashboard-"$ARCH" 2>/dev/null; then
            # Verify downloaded file is a valid ELF binary (not an HTML error
            # page, redirect, or empty file that curl saved with HTTP 200)
            DL_SIZE=$(stat -c %s /tmp/bpftune-dashboard-"$ARCH" 2>/dev/null || echo 0)
            DL_TYPE=$(file /tmp/bpftune-dashboard-"$ARCH" 2>/dev/null | head -1)
            if [ "$DL_SIZE" -lt 1000000 ] || ! echo "$DL_TYPE" | grep -q "ELF"; then
                warn "downloaded file is invalid (size=${DL_SIZE}, type=${DL_TYPE})"
                warn "  expected ELF binary >1MB — likely a CDN cache miss or HTML error page"
                warn "  will try source build or keep existing binary"
            else
                # Stop service BEFORE copying - avoids "Text file busy" on Linux
                # when the running binary has an open file handle.
                systemctl stop bpftune-collector-go 2>/dev/null || true
                sleep 2
                # Save old MD5 for post-install verification.
                # v0.9.116 fix: on hosts where the collector binary does not
                # exist yet, md5sum fails and -- with pipefail + set -e --
                # aborted the whole update at this line. Tolerate a missing
                # binary (OLD_MD5 stays empty, verification still compares
                # the new copy against the download).
                OLD_MD5=$(md5sum "$GO_BIN" 2>/dev/null | awk '{print $1}') || OLD_MD5=""
                # Copy and verify
                if cp /tmp/bpftune-dashboard-"$ARCH" "$GO_BIN" && chmod +x "$GO_BIN"; then
                    NEW_MD5=$(md5sum "$GO_BIN" 2>/dev/null | awk '{print $1}')
                    DL_MD5=$(md5sum /tmp/bpftune-dashboard-"$ARCH" 2>/dev/null | awk '{print $1}')
                    if [ "$NEW_MD5" = "$DL_MD5" ]; then
                        ok "Go binary updated from GitHub Releases (tag $DASH_TAG)"
                        ok "  verified: MD5=$NEW_MD5 size=${DL_SIZE} ELF confirmed"
                        BINARY_UPDATED=1
                    else
                        warn "post-copy verification FAILED: MD5 mismatch"
                        warn "  downloaded: $DL_MD5  installed: $NEW_MD5"
                        warn "  the cp may have been interrupted or the file is locked"
                        BINARY_UPDATED=0
                    fi
                else
                    warn "cp failed — binary not replaced"
                    BINARY_UPDATED=0
                fi
            fi
        else
            warn "download failed for $BIN_URL - will try source build or skip"
        fi
    else
        warn "no GitHub release with bpftune-dashboard-$ARCH asset found"
        warn "  this is normal right after a new release (CDN cache lag of 2-5 min)"
        warn "  or you may be rate-limited (unauthenticated API: 60 req/hour per IP)"
        warn "  will try source build or keep existing binary"""
    fi

    # --- 2c. Fallback: build from source if Go is installed ---
    # v0.9.117 fix: build the source that MATCHES the release we tried to
    # download. Was: whatever the $BRANCH checkout happened to be, which
    # after a failed download can be stale (the git checkout above tracks
    # a BRANCH, not a release). Now we fetch + check out the resolved
    # release tag before building, so the fallback always builds the
    # exact source behind the release. Falls back to the branch checkout
    # when no tag resolved. The version string now derives from the tag
    # (was hardcoded 0.9.104).
    # v0.9.116 fix: also require the Go source dir. A checkout on main
    # (bootstrap fallback) or a partial checkout has no dashboard/bin/go —
    # `cd` into it aborted the whole update under `set -e`. Skip to
    # "keep existing binary" instead.
    if [ "$BINARY_UPDATED" = "0" ] && [ -d /root/bpftune/.git ] && [ -d /root/bpftune/dashboard/bin/go ] && command -v go >/dev/null 2>&1; then
        printf "  building Go binary from source...\n"
        systemctl stop bpftune-collector-go 2>/dev/null || true
        sleep 2
        cd /root/bpftune
        BUILD_REF=""
        if [ -n "$DASH_TAG" ]; then
            if git fetch --depth 1 origin "refs/tags/$DASH_TAG:refs/tags/$DASH_TAG" >/dev/null 2>&1; then
                BUILD_REF="$DASH_TAG"
            fi
        fi
        if [ -n "$BUILD_REF" ]; then
            git checkout -q "$BUILD_REF" 2>/dev/null || true
            ok "source pinned to release tag $BUILD_REF"
        fi
        DASH_VER="${DASH_TAG#v}"
        if [ -z "$DASH_VER" ]; then
            DASH_VER=$(git rev-parse --short HEAD 2>/dev/null || echo source)
        fi
        cd dashboard/bin/go
        if CGO_ENABLED=0 go build -ldflags "-X main.dashVersionStr=$DASH_VER" -o "$GO_BIN" . && chmod +x "$GO_BIN"; then
            BUILD_SIZE=$(stat -c %s "$GO_BIN" 2>/dev/null || echo 0)
            BUILD_MD5=$(md5sum "$GO_BIN" 2>/dev/null | awk '{print $1}')
            if [ "$BUILD_SIZE" -gt 1000000 ]; then
                ok "Go binary rebuilt from source (version $DASH_VER)"
                ok "  verified: MD5=$BUILD_MD5 size=${BUILD_SIZE}"
                BINARY_UPDATED=1
            else
                warn "source build produced invalid binary (size=${BUILD_SIZE})"
                BINARY_UPDATED=0
            fi
        else
            warn "go build failed — keeping existing binary"
            BINARY_UPDATED=0
        fi
        cd /root/bpftune
    fi

    [ "$BINARY_UPDATED" = "0" ] && warn "could not update Go binary - keeping existing"

    # --- 2d. Deploy frontend files ---
    if [ -d /root/bpftune/dashboard/bin ]; then
        cp /root/bpftune/dashboard/bin/dashboard.js "$DASH_BIN"/ 2>/dev/null || true
        cp /root/bpftune/dashboard/bin/dashboard.css "$DASH_BIN"/ 2>/dev/null || true
        cp /root/bpftune/dashboard/bin/index.html "$DASH_BIN"/ 2>/dev/null || true
        cp /root/bpftune/dashboard/bin/labels-api.py "$DASH_BIN"/ 2>/dev/null || true
        cp /root/bpftune/dashboard/bin/chart.umd.min.js "$DASH_BIN"/ 2>/dev/null || true
        cp /root/bpftune/dashboard/bin/chartjs-adapter-date-fns.bundle.min.js "$DASH_BIN"/ 2>/dev/null || true
        # ALSO copy to SERVED (histDir) - Go HTTP handler looks for index.html here
        cp "$DASH_BIN"/index.html "$SERVED"/ 2>/dev/null || true
        cp "$DASH_BIN"/dashboard.js "$SERVED"/ 2>/dev/null || true
        cp "$DASH_BIN"/dashboard.css "$SERVED"/ 2>/dev/null || true
        cp "$DASH_BIN"/chart.umd.min.js "$SERVED"/ 2>/dev/null || true
        cp "$DASH_BIN"/chartjs-adapter-date-fns.bundle.min.js "$SERVED"/ 2>/dev/null || true
        chmod 644 "$SERVED"/*.css "$SERVED"/*.js 2>/dev/null || true
        chmod 644 "$DASH_BIN"/*.css "$DASH_BIN"/*.js 2>/dev/null || true
        chmod 755 "$DASH_BIN"/labels-api.py 2>/dev/null || true
        ok "frontend files synced"
    else
        # No local checkout: download frontend files from GitHub.
        # v0.9.116 fix: when the releases API was rate-limited/unavailable,
        # DASH_TAG was empty and the raw.githubusercontent URL contained
        # "//" -> every file 404'd while the script still printed
        # "frontend files downloaded from GitHub". Fall back to the branch
        # ref, verify each file landed, and only copy non-empty files.
        FE_REF="${DASH_TAG:-$BRANCH}"
        warn "no local checkout - downloading frontend files from GitHub ($FE_REF)"
        FE_OK=0
        for ff in index.html dashboard.js dashboard.css chart.umd.min.js chartjs-adapter-date-fns.bundle.min.js labels-api.py; do
            if curl -fsSL -o "$DASH_BIN/$ff" \
                "https://raw.githubusercontent.com/${REPO}/${FE_REF}/dashboard/bin/$ff" 2>/dev/null \
                && [ -s "$DASH_BIN/$ff" ]; then
                FE_OK=$((FE_OK + 1))
            else
                rm -f "$DASH_BIN/$ff" 2>/dev/null || true
            fi
        done
        for ff in index.html dashboard.js dashboard.css chart.umd.min.js chartjs-adapter-date-fns.bundle.min.js; do
            [ -s "$DASH_BIN/$ff" ] && cp "$DASH_BIN/$ff" "$SERVED"/ 2>/dev/null || true
        done
        chmod 644 "$SERVED"/*.css "$SERVED"/*.js 2>/dev/null || true
        chmod 644 "$DASH_BIN"/*.css "$DASH_BIN"/*.js 2>/dev/null || true
        chmod 755 "$DASH_BIN"/labels-api.py 2>/dev/null || true
        if [ "$FE_OK" -ge 5 ]; then
            ok "frontend files downloaded from GitHub ($FE_OK/6)"
        else
            warn "frontend download incomplete ($FE_OK/6 files) - dashboard may serve stale/missing files; re-run update.sh later"
        fi
    fi

    # --- 2d-b. Lean resource-limit drop-ins + legacy cleanup (v0.9.135) ---
    # The v0.9.135 dashboard branch ships CPU-bounding systemd drop-ins and
    # a legacy-cleanup script in dashboard/systemd/lean/. The binary swap
    # above fixes the 100%-CPU root cause; these complete the fix by
    # bounding service scheduling (CPUQuota) and removing v0.9.104-era
    # double-processing (python cron renderer + python HTTP server on 8080).
    # Idempotent; the files' presence in the checkout is the version gate
    # (they only exist on the dashboard branch since v0.9.135).
    LEAN_SRC=/root/bpftune/dashboard/systemd/lean
    if [ -d "$LEAN_SRC" ]; then
        if [ -f "$LEAN_SRC/bpftune-collector-go.service.d-10-lean.conf" ]; then
            mkdir -p /etc/systemd/system/bpftune-collector-go.service.d
            cp "$LEAN_SRC/bpftune-collector-go.service.d-10-lean.conf" \
               /etc/systemd/system/bpftune-collector-go.service.d/10-lean.conf \
               || warn "could not install collector drop-in"
            ok "collector drop-in installed (CPUQuota=30%, RestartSec=15, MemoryMax=320M)"
        fi
        if [ -f "$LEAN_SRC/bpftune-met-trace.service.d-10-lean.conf" ]; then
            mkdir -p /etc/systemd/system/bpftune-met-trace.service.d
            cp "$LEAN_SRC/bpftune-met-trace.service.d-10-lean.conf" \
               /etc/systemd/system/bpftune-met-trace.service.d/10-lean.conf \
               || warn "could not install trace drop-in"
            ok "trace-service drop-in installed (CPUQuota=10%, Nice=19)"
        fi
        if [ -f "$LEAN_SRC/cleanup-legacy.sh" ]; then
            bash "$LEAN_SRC/cleanup-legacy.sh" || warn "cleanup-legacy.sh reported an issue (continuing)"
        fi
        systemctl daemon-reload
    else
        warn "no dashboard/systemd/lean/ in checkout (pre-v0.9.135 dashboard branch) - skipping drop-ins"
    fi

    # --- 2e. Restart Go collector ---
    # v0.9.8: strip --collector-mode flag from service file (lean is default)
    SERVICE_FILE="/etc/systemd/system/bpftune-collector-go.service"
    if [ -f "$SERVICE_FILE" ] && grep -q "collector-mode" "$SERVICE_FILE" 2>/dev/null; then
        sed -i 's/ --collector-mode=[a-z]*//g' "$SERVICE_FILE"
        systemctl daemon-reload
    fi

    systemctl restart bpftune-collector-go 2>/dev/null \
        || systemctl start bpftune-collector-go 2>/dev/null \
        || true
    sleep 5

    if systemctl is-active bpftune-collector-go >/dev/null 2>&1; then
        ok "bpftune-collector-go restarted"
        # Show PID + RSS so user can verify the update took effect
        PID=$(systemctl show -p MainPID --value bpftune-collector-go 2>/dev/null || echo "")
        if [ -n "$PID" ] && [ "$PID" != "0" ]; then
            RSS_KB=$(awk '/^VmRSS:/ {print $2}' /proc/$PID/status 2>/dev/null || echo 0)
            RSS_MB=$((RSS_KB / 1024))
            VER_LINE=$(journalctl -u bpftune-collector-go -n 30 --no-pager 2>/dev/null \
                | grep -E "version|v0\.9\." | tail -1 || echo "")
            printf "  PID=%s  RSS=%dMB  %s\n" "$PID" "$RSS_MB" "$VER_LINE"
        fi
    else
        warn "bpftune-collector-go failed to start - check: journalctl -u bpftune-collector-go -n 30"
    fi

    # --- 2f. Verify dashboard responds ---
    sleep 5
    for p in 8082 8080; do
        if curl -fsS "http://127.0.0.1:$p/current.json" 2>/dev/null \
            | python3 -c "import json,sys; d=json.load(sys.stdin); b=d.get('buckets',[]); print(f'  current.json OK on port $p, {len(b)} buckets')" 2>/dev/null; then
            ok "dashboard responding on port $p"
            break
        fi
    done
fi

# ---------- Step 3: trace service fix (always overwrite) ----------
# v0.9.104 fix: trace service used 'cat trace_pipe' which BLOCKS indefinitely
# when no BPF events are being generated (idle hosts). The cat syscall hangs,
# the 'sleep' never runs, the log file's mtime never updates, dashboard shows
# 'Issues detected - Log Freshness: 14m old' even though bpftune is fine.
#
# Always overwrite the trace service file with the unblocking version.
# Idempotent - safe to run on every update.sh invocation.
if [ "$DO_DASHBOARD" = 1 ]; then
    step "3. Fix trace service (unblock cat trace_pipe)"
    TRACE_SVC=/etc/systemd/system/bpftune-met-trace.service
    cat > "$TRACE_SVC" <<'EOF'
[Unit]
Description=bpftune trace_pipe capture to /var/log/bpftune-met-live.log
After=bpftune.service
Wants=bpftune.service

[Service]
Type=simple
ExecStart=/bin/sh -c 'while true; do timeout 1 cat /sys/kernel/tracing/trace_pipe >> /var/log/bpftune-met-live.log 2>/dev/null; touch /var/log/bpftune-met-live.log; sleep 1; done'
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable bpftune-met-trace 2>/dev/null || true
    if systemctl is-active bpftune-met-trace >/dev/null 2>&1; then
        systemctl restart bpftune-met-trace 2>/dev/null || true
        ok "trace service restarted with unblocking ExecStart"
    else
        systemctl start bpftune-met-trace 2>/dev/null || true
        ok "trace service started with unblocking ExecStart"
    fi
    sleep 2
    # Verify the log file mtime is now fresh (< 5s old)
    if [ -f /var/log/bpftune-met-live.log ]; then
        LOG_AGE=$(($(date +%s) - $(stat -c %Y /var/log/bpftune-met-live.log)))
        printf "  log freshness: %ds old (target: < 5s)\n" "$LOG_AGE"
    fi

    # v0.9.104 cache-invalidation fix: the dashboard collector's
    # getServiceHealth() result is cached for 5 minutes (added in v0.9.104
    # to reduce CPU). If the collector restarted in Step 2 BEFORE the trace
    # service was fixed in Step 3, the first collect() cycle would have
    # cached the STALE log freshness (mtime was still old at that moment).
    # The cache would then show stale data for 5 minutes despite the trace
    # service now being healthy.
    #
    # Fix: restart the collector AFTER the trace service is fixed. This
    # invalidates the cache, and the first collect() cycle (within ~30s)
    # reads the now-fresh file mtime and caches the correct value.
    printf "  restarting collector to invalidate service_health cache...\n"
    systemctl restart bpftune-collector-go 2>/dev/null || true
    sleep 5
    if systemctl is-active bpftune-collector-go >/dev/null 2>&1; then
        ok "collector restarted (cache invalidated, will read fresh log mtime on next collect)"
    fi
fi

# ---------- Step 3b: logrotate for the trace log (idempotent) ----------
# v0.9.126 fix: install.sh now ships this, but hosts installed before that
# never got it — /var/log/bpftune-met-live.log grows unbounded (a new line
# per decision event with bpf_debug=1). Always (re)write; identical content
# to install.sh so the two never diverge. copytruncate because the trace
# service keeps appending to the same path.
step "3b. Logrotate for the trace log"
cat > /etc/logrotate.d/bpftune-dashboard <<'EOF'
# managed by bpftune update.sh — trace_pipe capture log
/var/log/bpftune-met-live.log {
    weekly
    rotate 4
    compress
    missingok
    notifempty
    copytruncate
}
EOF
chmod 644 /etc/logrotate.d/bpftune-dashboard
ok "logrotate configured for bpftune-met-live.log (weekly, 4 rotations)"

# ---------- Step 4: Remove stale GODEBUG=madvdontneed (v0.9.107) ----------
# v0.9.105 added GODEBUG=madvdontneed=1 to the service file. This caused
# CPU spikes every few seconds (Go's background scavenger works harder with
# MADV_DONTNEED). v0.9.107 removed it from update.sh, but hosts that ran
# the v0.9.105 update still have the line. Remove it now.
if [ "$DO_DASHBOARD" = 1 ]; then
    COLLECTOR_SVC=/etc/systemd/system/bpftune-collector-go.service
    if [ -f "$COLLECTOR_SVC" ] && grep -q 'GODEBUG=madvdontneed' "$COLLECTOR_SVC" 2>/dev/null; then
        sed -i '/GODEBUG=madvdontneed/d' "$COLLECTOR_SVC"
        systemctl daemon-reload
        systemctl restart bpftune-collector-go 2>/dev/null || true
        ok "removed stale GODEBUG=madvdontneed=1 + restarted collector"
    fi
fi

# ---------- Step 5: system policy (idle disk scheduling + swap policy) ----------
# v0.9.119: the 5-minute render work caused periodic 100%-CPU / high-iowait
# spikes on memory-tight hosts. Two GENERIC system policies remove the
# amplifiers. Nothing here is specific to any one collector or binary:
#
#   1. IOSchedulingClass=idle for every bpftune* unit (pattern match, not
#      a hardcoded service): background work (chart renders, log capture,
#      state saves) must never compete with the real workloads for the
#      disk. The scheduler runs them only when the disk is otherwise
#      free.  Note: applies at service START, so changed units are
#      restarted once here (idempotent — only when the drop-in is new).
#
#   2. vm.swappiness=10 (system-wide, via /etc/sysctl.d): when page-cache
#      churn happens, drop COLD CACHE instead of swapping HOT application
#      pages. This is eviction policy, not memory capacity.
#
# Idempotent: re-running is a no-op when already configured.
step "5. System policy (idle disk scheduling + swap policy)"

# 5a. swappiness — system-wide, not tied to any unit.
SYSCTL_FILE=/etc/sysctl.d/99-bpftune-swap.conf
if [ ! -f "$SYSCTL_FILE" ] || ! grep -q '^vm.swappiness=10' "$SYSCTL_FILE" 2>/dev/null; then
    printf 'vm.swappiness=10\n' > "$SYSCTL_FILE"
    sysctl -w vm.swappiness=10 >/dev/null 2>&1 || true
    ok "vm.swappiness=10 applied ($SYSCTL_FILE)"
else
    ok "vm.swappiness=10 already set"
fi

# 5b. IOSchedulingClass=idle drop-in for EVERY bpftune unit (generic).
# Pattern match — no specific collector is hardcoded; future bpftune*
# units are covered automatically.
UNITS=$(systemctl list-unit-files --plain --no-legend 'bpftune*.service' 2>/dev/null \
    | awk '{print $1}' | grep -v '@' | sort -u)
if [ -z "$UNITS" ]; then
    UNITS=$(ls /etc/systemd/system/*.service /lib/systemd/system/*.service /usr/lib/systemd/system/*.service 2>/dev/null \
        | xargs -n1 basename 2>/dev/null | grep '^bpftune' | sort -u)
fi
for u in $UNITS; do
    DROPIN_DIR="/etc/systemd/system/$u.d"
    DROPIN="$DROPIN_DIR/zz-idle-io.conf"
    mkdir -p "$DROPIN_DIR"
    if [ -f "$DROPIN" ] && grep -q 'IOSchedulingClass=idle' "$DROPIN" 2>/dev/null; then
        ok "$u already idle-scheduled"
        continue
    fi
    cat > "$DROPIN" <<'EOF'
[Service]
IOSchedulingClass=idle
EOF
    ok "IOSchedulingClass=idle -> $u"
    # Restart if active so the policy takes effect now (IOSchedulingClass
    # is applied at service start). Only runs when the drop-in is new.
    if systemctl is-active "$u" >/dev/null 2>&1; then
        systemctl daemon-reload
        systemctl restart "$u" 2>/dev/null || true
        ok "restarted $u (policy active)"
    fi
done

# ---------- Summary ----------
step "Update Complete"
printf "  bpftune:   %s\n" "$(dpkg-query -W -f='${Version}' bpftune 2>/dev/null || echo 'not installed')"
if [ -d /root/bpftune/.git ]; then
    cd /root/bpftune 2>/dev/null
    printf "  dashboard: %s (branch: %s)\n" \
        "$(git rev-parse --short HEAD 2>/dev/null || echo '?')" \
        "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
else
    printf "  dashboard: not installed\n"
fi

svc_status() {
    local s
    s=$(systemctl is-active "$1" 2>/dev/null || echo "inactive")
    case "$s" in
        active) ok "$1: active" ;;
        *)      warn "$1: $s" ;;
    esac
}
svc_status bpftune
[ "$DO_DASHBOARD" = 1 ] && svc_status bpftune-collector-go
[ "$DO_DASHBOARD" = 1 ] && [ -d /root/bpftune/.git ] && svc_status bpftune-met-trace

printf "\nDone.\n"
