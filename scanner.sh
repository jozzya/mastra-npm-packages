#!/bin/bash

# Mastra npm Package Compromise Scanner
# Attack date: 2026-06-17 (~01:10-02:40 UTC)
# Compromised npm account: ehindero (hijacked @mastra contributor)
# Vector: easy-day-js typosquat injected as a dependency into 140+ @mastra/* packages
# Payload: postinstall 'node setup.cjs' -> credential stealer + RAT

IMPORT_FILE="$(dirname "$0")/import.json"

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# Known-bad SHA-256 hashes (Socket-confirmed primary anchors).
SETUP_CJS_HASH="b122a9873bedf145ae2a7fd024b5f309007dbb025149f4dc4ac3f7e4f32a36a4"   # setup.cjs stage-1 postinstall dropper
EASYDAY_PKGJSON_HASH="c38954e85bf5433e61e7c8f4230336695624ae88b6953afabf7bf817aa91b638" # easy-day-js@1.11.22 package.json
STAGE2_HASH="221c45a790dec2a296af57969e1165a16f8f49733aeab64c0bbd768d9943badf"        # protocal.cjs stage-2 stealer/RAT

BAD_HASHES=("$SETUP_CJS_HASH" "$EASYDAY_PKGJSON_HASH" "$STAGE2_HASH")

# C2 infrastructure (Hostwinds LLC, AS54290).
C2_IPS=("23.254.164.92" "23.254.164.123")
C2_DOMAINS=("hwsrv-1327786.hostwindsdns.com" "hwsrv-1327785.hostwindsdns.com")

# The malicious dependency that ALL compromised Mastra packages pull in.
MALICIOUS_DEP="easy-day-js"

# ──────────────────────────────────────────────
# Usage
# ──────────────────────────────────────────────

usage() {
    echo "Usage:"
    echo "  ./scanner.sh                  Scan current directory"
    echo "  ./scanner.sh /path/to/project Scan a specific project"
    echo "  ./scanner.sh --scan-dir /path Scan ALL subdirectories inside /path"
    exit 1
}

# ──────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────

sha256_hash() {
    if command -v sha256sum &>/dev/null; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum &>/dev/null; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "UNAVAILABLE"
    fi
}

# Find a lockfile for the project (package-lock.json or pnpm/yarn fallbacks).
find_lockfile() {
    local dir="$1"
    if [[ -f "$dir/package-lock.json" ]]; then
        echo "$dir/package-lock.json"; return
    fi
    find "$dir" -maxdepth 3 \
        \( -name "package-lock.json" -o -name "pnpm-lock.yaml" -o -name "yarn.lock" \) \
        -not -path "*/node_modules/*" -not -path "*/vendor/*" 2>/dev/null | head -1
}

# ──────────────────────────────────────────────
# Core scan function - scans a single project
# ──────────────────────────────────────────────

scan_project() {
    local PROJECT_DIR="$1"
    local IOC_COUNT=0

    LOCKFILE=$(find_lockfile "$PROJECT_DIR")

    # ── CHECK 1: easy-day-js malicious dependency (the universal indicator) ──

    echo -e "  ${BOLD}[CHECK 1/4]${NC} Checking for the ${MALICIOUS_DEP} malicious dependency ..."
    DEP_HITS=0

    if [[ -n "$LOCKFILE" && -f "$LOCKFILE" ]]; then
        if [[ "$LOCKFILE" == *package-lock.json ]]; then
            found_versions=$(jq -r \
                --arg dep "$MALICIOUS_DEP" '
                [
                    ((.packages // {}) | to_entries[]
                        | select(.key | test("(^|/)node_modules/" + $dep + "$"))
                        | .value.version),
                    ((.dependencies // {}) | to_entries[]
                        | select(.key == $dep) | .value.version)
                ] | map(select(. != null)) | unique | .[]
            ' "$LOCKFILE" 2>/dev/null)
        else
            # pnpm/yarn lockfiles are not JSON - fall back to a grep.
            found_versions=$(grep -oE "${MALICIOUS_DEP}[@: '\"]+[0-9]+\.[0-9]+\.[0-9]+" "$LOCKFILE" 2>/dev/null \
                | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | sort -u)
        fi

        if [[ -n "$found_versions" ]]; then
            while read -r v; do
                [[ -z "$v" ]] && continue
                if [[ "$v" == "1.11.22" ]]; then
                    echo -e "  ${RED}[CRITICAL]${NC} ${BOLD}${MALICIOUS_DEP}@$v${NC} present - WEAPONIZED version with postinstall dropper"
                else
                    echo -e "  ${RED}[CRITICAL]${NC} ${BOLD}${MALICIOUS_DEP}@$v${NC} present - never a legitimate dependency, remove it"
                fi
                DEP_HITS=$((DEP_HITS + 1))
            done <<< "$found_versions"
        fi
    fi

    # Also scan any package.json (root + node_modules) for a direct reference.
    pkgjson_hits=$(grep -rl "\"${MALICIOUS_DEP}\"" "$PROJECT_DIR" \
        --include="package.json" 2>/dev/null | head -20)
    if [[ -n "$pkgjson_hits" ]]; then
        while read -r f; do
            [[ -z "$f" ]] && continue
            REL="${f#"$PROJECT_DIR"/}"
            echo -e "  ${RED}[CRITICAL]${NC} ${MALICIOUS_DEP} referenced in ${BOLD}$REL${NC}"
            DEP_HITS=$((DEP_HITS + 1))
        done <<< "$pkgjson_hits"
    fi

    if [[ "$DEP_HITS" -eq 0 ]]; then
        echo -e "  ${GREEN}[PASS]${NC} ${MALICIOUS_DEP} not found"
    else
        IOC_COUNT=$((IOC_COUNT + DEP_HITS))
    fi

    # ── CHECK 2: Compromised Mastra packages ──

    echo -e "  ${BOLD}[CHECK 2/4]${NC} Scanning for compromised Mastra packages ..."
    MATCH_COUNT=0

    if [[ -z "$LOCKFILE" || ! -f "$LOCKFILE" ]]; then
        echo -e "  ${YELLOW}[SKIP]${NC} No lockfile found"
    elif [[ "$LOCKFILE" != *package-lock.json ]]; then
        echo -e "  ${YELLOW}[WARN]${NC} Non-npm lockfile ($(basename "$LOCKFILE")) - run 'npm ls @mastra/core easy-day-js' to confirm"
    else
        # Scope wildcard entries from import.json (e.g. @mastra/*).
        while IFS= read -r scope_entry; do
            scope="${scope_entry%/\*}"
            scope_hits=$(jq -r \
                --arg scope "$scope" '
                [
                    ((.packages // {}) | keys[] | select(contains($scope + "/"))),
                    ((.dependencies // {}) | keys[] | select(startswith($scope + "/")))
                ] | map(sub(".*node_modules/"; "")) | unique | .[]
            ' "$LOCKFILE" 2>/dev/null)

            if [[ -n "$scope_hits" ]]; then
                echo -e "  ${YELLOW}[WARN]${NC} ${BOLD}$scope${NC} packages present - verify provenance / pin to a clean release:"
                echo "$scope_hits" | while read -r pkg; do echo -e "           ${YELLOW}-> $pkg${NC}"; done
            fi
        done < <(jq -r '.[] | select(.package | endswith("/*")) | .package' "$IMPORT_FILE")

        # Specific package@version entries from import.json.
        while IFS= read -r entry; do
            pkg=$(echo "$entry" | jq -r '.package')
            ver=$(echo "$entry" | jq -r '.version')
            severity=$(echo "$entry" | jq -r '.severity')
            note=$(echo "$entry" | jq -r '.note')

            # Wildcard scope entries handled above; easy-day-js handled in CHECK 1.
            [[ "$pkg" == *"/*" ]] && continue
            [[ "$pkg" == "$MALICIOUS_DEP" ]] && continue

            if [[ "$ver" == "*" ]]; then
                match_exists=$(jq -r \
                    --arg pkg "$pkg" '
                    ((.packages // {}) | to_entries
                        | any(.key | test("(^|/)node_modules/" + $pkg + "$")))
                    or
                    ((.dependencies // {}) | has($pkg))
                ' "$LOCKFILE" 2>/dev/null)
            else
                match_exists=$(jq -r \
                    --arg pkg "$pkg" \
                    --arg ver "$ver" '
                    (
                        (.packages // {}) | to_entries
                        | any(
                            (.key | test("(^|/)node_modules/" + $pkg + "$")) and
                            (.value.version == $ver)
                        )
                    )
                    or
                    (
                        ((.dependencies // {}) | has($pkg))
                        and ((.dependencies // {})[$pkg].version == $ver)
                    )
                ' "$LOCKFILE" 2>/dev/null)
            fi

            if [[ "$match_exists" == "true" ]]; then
                echo -e "  ${RED}[${severity}]${NC} ${BOLD}$pkg@$ver${NC} - $note"
                MATCH_COUNT=$((MATCH_COUNT + 1))
            fi
        done < <(jq -c '.[]' "$IMPORT_FILE")

        if [[ "$MATCH_COUNT" -eq 0 ]]; then
            echo -e "  ${GREEN}[PASS]${NC} No known-compromised Mastra package versions in lockfile"
        else
            IOC_COUNT=$((IOC_COUNT + MATCH_COUNT))
        fi
    fi

    # ── CHECK 3: postinstall dropper & payload files in node_modules ──

    echo -e "  ${BOLD}[CHECK 3/4]${NC} Checking node_modules for dropper / payload files ..."
    DROPPER_FOUND=false

    # setup.cjs (stage-1) and protocal.cjs (stage-2) dropped inside packages.
    while IFS= read -r f; do
        [[ -z "$f" ]] && continue
        REL="${f#"$PROJECT_DIR"/}"
        h=$(sha256_hash "$f")
        matched=false
        for bad in "${BAD_HASHES[@]}"; do
            if [[ "$h" == "$bad" ]]; then
                echo -e "  ${RED}[CRITICAL]${NC} ${BOLD}$REL${NC} matches known-bad hash $bad"
                matched=true
                DROPPER_FOUND=true
                IOC_COUNT=$((IOC_COUNT + 1))
                break
            fi
        done
        if [[ "$matched" == false ]]; then
            echo -e "  ${YELLOW}[WARN]${NC} Suspicious payload filename present: ${BOLD}$REL${NC} (hash $h - verify)"
            DROPPER_FOUND=true
            IOC_COUNT=$((IOC_COUNT + 1))
        fi
    done < <(find "$PROJECT_DIR" -path "*/node_modules/*" \
                \( -name "setup.cjs" -o -name "protocal.cjs" -o -name "protocol.cjs" \) 2>/dev/null)

    # postinstall hook invoking setup.cjs in any installed package.json.
    hook_hits=$(grep -rlE '"postinstall"[[:space:]]*:[[:space:]]*"node[[:space:]]+setup\.cjs' \
        "$PROJECT_DIR" --include="package.json" 2>/dev/null | head -20)
    if [[ -n "$hook_hits" ]]; then
        while read -r f; do
            [[ -z "$f" ]] && continue
            REL="${f#"$PROJECT_DIR"/}"
            echo -e "  ${RED}[CRITICAL]${NC} malicious postinstall hook (node setup.cjs) in ${BOLD}$REL${NC}"
            DROPPER_FOUND=true
            IOC_COUNT=$((IOC_COUNT + 1))
        done <<< "$hook_hits"
    fi

    if [[ "$DROPPER_FOUND" == false ]]; then
        echo -e "  ${GREEN}[PASS]${NC} No dropper / payload files in node_modules"
    fi

    # ── CHECK 4: Host persistence artifacts (stealer + RAT) ──

    echo -e "  ${BOLD}[CHECK 4/4]${NC} Checking for host persistence artifacts ..."
    ARTIFACT_FOUND=false

    flag_artifact() {
        echo -e "  ${RED}[CRITICAL]${NC} $1"
        ARTIFACT_FOUND=true
        IOC_COUNT=$((IOC_COUNT + 1))
    }

    # Persistence directory (cross-platform).
    for nd in \
        "$HOME/Library/NodePackages" \
        "$HOME/.config/NodePackages" \
        "/c/ProgramData/NodePackages" \
        "$PROGRAMDATA/NodePackages"; do
        [[ -n "$nd" && -d "$nd" ]] && flag_artifact "NodePackages persistence dir: ${BOLD}$nd${NC}"
    done

    # macOS LaunchAgent.
    [[ -e "$HOME/Library/LaunchAgents/com.nvm.protocal.plist" ]] && \
        flag_artifact "macOS LaunchAgent: ${BOLD}$HOME/Library/LaunchAgents/com.nvm.protocal.plist${NC}"

    # Linux systemd user unit (two reported paths).
    for unit in \
        "$HOME/.config/systemd/user/nvmconf.service" \
        "$HOME/.config/systemd/nvmconf/nvmconf.service"; do
        [[ -e "$unit" ]] && flag_artifact "Linux systemd unit: ${BOLD}$unit${NC}"
    done

    # Windows Run-key value (best effort, only when reg is available).
    if command -v reg &>/dev/null; then
        if reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v NvmProtocal &>/dev/null; then
            flag_artifact "Windows Run-key value ${BOLD}NvmProtocal${NC} present"
        fi
    fi

    # Beacon / marker files in TMPDIR and HOME.
    for base in "${TMPDIR:-/tmp}" "$HOME"; do
        for marker in ".pkg_history" ".pkg_logs"; do
            [[ -e "$base/$marker" ]] && flag_artifact "loader beacon file: ${BOLD}$base/$marker${NC}"
        done
    done

    if [[ "$ARTIFACT_FOUND" == false ]]; then
        echo -e "  ${GREEN}[PASS]${NC} No persistence artifacts"
    fi

    return $IOC_COUNT
}

# ──────────────────────────────────────────────
# Remediation block (shared by both modes)
# ──────────────────────────────────────────────

print_remediation() {
    echo -e "${BOLD}Immediate actions:${NC}"
    echo "  1. Do NOT clean in place - this is an infostealer + RAT. Rebuild from a known-good state."
    echo "  2. Rotate ALL credentials reachable from affected machines (npm tokens, GitHub PATs,"
    echo "     AWS keys, SSH keys, browser-stored secrets, CI/CD secrets)."
    echo "  3. Remove easy-day-js entirely - it is never a legitimate dependency."
    echo "  4. Reinstall with 'npm install --ignore-scripts'; pin @mastra/* to a"
    echo "     GitHub-Actions-published release (e.g. @mastra/core >= 1.42.0). Verify provenance."
    echo "  5. Delete persistence artifacts on every dev/CI host:"
    echo "       - Windows Run-key value 'NvmProtocal' + C:\\ProgramData\\NodePackages"
    echo "       - macOS ~/Library/LaunchAgents/com.nvm.protocal.plist + ~/Library/NodePackages"
    echo "       - Linux ~/.config/systemd/user/nvmconf.service + ~/.config/NodePackages"
    echo "  6. Block C2 at network/DNS:"
    echo "       23.254.164.92:8000, 23.254.164.123:443"
    echo "       hwsrv-1327786.hostwindsdns.com, hwsrv-1327785.hostwindsdns.com"
    echo "  7. Hunt for beacon files: .pkg_history, .pkg_logs (in TMPDIR / HOME)."
    echo "  8. Audit anything installed/built on 2026-06-17; adopt 'npm ci --ignore-scripts' as policy."
}

# ──────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────

echo ""
echo -e "${BOLD}Mastra npm Package Compromise Scanner${NC}"
echo -e "${CYAN}Attack: 2026-06-17 ~01:10-02:40 UTC | npm account: ehindero${NC}"
echo -e "${CYAN}Vector: easy-day-js typosquat -> 140+ compromised @mastra/* packages${NC}"
echo "---"

# Parse arguments.
SCAN_DIR=""
TARGET=""

if [[ "$1" == "--scan-dir" ]]; then
    if [[ -z "$2" || ! -d "$2" ]]; then
        echo -e "${RED}Error: '$2' is not a valid directory.${NC}"
        usage
    fi
    SCAN_DIR="$2"
elif [[ "$1" == "--help" || "$1" == "-h" ]]; then
    usage
elif [[ -n "$1" ]]; then
    if [[ ! -d "$1" ]]; then
        echo -e "${RED}Error: '$1' is not a valid directory.${NC}"
        usage
    fi
    TARGET="$1"
fi

# ── Single project mode ──

if [[ -z "$SCAN_DIR" ]]; then
    TARGET="${TARGET:-.}"
    echo ""
    echo -e "${BOLD}Scanning: ${CYAN}$TARGET${NC}"
    echo ""

    scan_project "$TARGET"
    TOTAL=$?

    echo ""
    echo "==========================================="
    if [[ "$TOTAL" -gt 0 ]]; then
        echo -e "${RED}${BOLD}RESULT: COMPROMISED${NC}"
        echo ""
        print_remediation
    else
        echo -e "${GREEN}${BOLD}RESULT: CLEAN${NC}"
        echo -e "${GREEN}No indicators of the Mastra npm compromise found.${NC}"
    fi
    echo "==========================================="
    echo ""
    exit 0
fi

# ── Multi-repo scan mode ──

echo ""
echo -e "${BOLD}Scanning all repos in: ${CYAN}$SCAN_DIR${NC}"
echo ""

TOTAL_REPOS=0
CLEAN_REPOS=0
FLAGGED_REPOS=0
FLAGGED_LIST=()

for dir in "$SCAN_DIR"/*/; do
    [[ ! -d "$dir" ]] && continue
    REPO_NAME=$(basename "$dir")
    TOTAL_REPOS=$((TOTAL_REPOS + 1))

    echo -e "${BOLD}[$TOTAL_REPOS] $REPO_NAME${NC}"

    scan_project "$dir"
    RESULT=$?

    if [[ "$RESULT" -gt 0 ]]; then
        echo -e "  ${RED}${BOLD}>> FLAGGED ($RESULT issues)${NC}"
        FLAGGED_REPOS=$((FLAGGED_REPOS + 1))
        FLAGGED_LIST+=("$REPO_NAME ($RESULT issues)")
    else
        echo -e "  ${GREEN}>> CLEAN${NC}"
        CLEAN_REPOS=$((CLEAN_REPOS + 1))
    fi
    echo ""
done

# ── Summary ──

echo "==========================================="
echo -e "${BOLD}SCAN COMPLETE${NC}"
echo ""
echo -e "  Total repos scanned:  ${BOLD}$TOTAL_REPOS${NC}"
echo -e "  Clean:                ${GREEN}${BOLD}$CLEAN_REPOS${NC}"
echo -e "  Flagged:              ${RED}${BOLD}$FLAGGED_REPOS${NC}"

if [[ "$FLAGGED_REPOS" -gt 0 ]]; then
    echo ""
    echo -e "${RED}${BOLD}Flagged repositories:${NC}"
    for repo in "${FLAGGED_LIST[@]}"; do
        echo -e "  ${RED}-> $repo${NC}"
    done
    echo ""
    print_remediation
else
    echo ""
    echo -e "${GREEN}${BOLD}All repositories are clean.${NC}"
fi
echo "==========================================="
echo ""
