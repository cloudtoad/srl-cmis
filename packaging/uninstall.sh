#!/bin/sh
# Standalone uninstaller for srl-cmis on Nokia SR Linux.
# Delegates to `cmis uninstall` when Python bytecode matches, with a pure POSIX
# shell fallback so removal still succeeds after NOS upgrades across Python versions.
set -eu

INSTALL_PREFIX="/etc/opt/srlinux/cmis"

for _mod in "${INSTALL_PREFIX}/cmis.pyc" "${INSTALL_PREFIX}/cmis.py"; do
    if [ -f "$_mod" ] && [ -x /usr/bin/python3 ]; then
        if /usr/bin/python3 -I "$_mod" uninstall --help >/dev/null 2>&1; then
            exec /usr/bin/python3 -I "$_mod" uninstall "$@"
        fi
    fi
done

DRY_RUN=0
KEEP_CONFIG=0
ROOT="/"

while [ "$#" -gt 0 ]; do
    case "$1" in
        -n|--dry-run|dry-run)
            DRY_RUN=1
            shift
            ;;
        --keep-config|keep-config)
            KEEP_CONFIG=1
            shift
            ;;
        -y|--yes|yes)
            shift
            ;;
        --root|root)
            ROOT="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: uninstall.sh [--dry-run] [--keep-config] [--root <dir>]"
            exit 0
            ;;
        *)
            echo "uninstall.sh: error: unknown argument '$1'" >&2
            exit 2
            ;;
    esac
done

ROOT_CLEAN="${ROOT%/}"
if [ -z "$ROOT_CLEAN" ]; then
    IS_LIVE=1
    PFX=""
else
    IS_LIVE=0
    PFX="$ROOT_CLEAN"
fi

if [ "$DRY_RUN" -eq 0 ] && [ "$IS_LIVE" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
    echo "cmis: error: uninstall requires root privileges in bash (run: sudo cmis uninstall)" >&2
    exit 2
fi

SR_CLI=""
if [ "$IS_LIVE" -eq 1 ]; then
    for _cand in "$(command -v sr_cli 2>/dev/null || true)" /usr/local/bin/sr_cli /opt/srlinux/bin/sr_cli /usr/bin/sr_cli; do
        if [ -n "$_cand" ] && [ -x "$_cand" ]; then
            SR_CLI="$_cand"
            break
        fi
    done
fi

if [ "$DRY_RUN" -eq 1 ]; then
    echo "srl-cmis Uninstall (DRY-RUN PREVIEW) [root=${ROOT}]"
else
    echo "srl-cmis Uninstall [root=${ROOT}]"
fi

NEED_STARTUP_SAVE=0
if [ "$KEEP_CONFIG" -eq 0 ] && [ -n "$SR_CLI" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "  - [dry-run] clean_config: $SR_CLI -ed --timeout 15000 --post-command \"commit now\" -- \"delete / interface * cmis *\""
    else
        _CFG_OUT=$("$SR_CLI" -d --timeout 10000 -- "info flat interface * cmis *" 2>/dev/null || true)
        if printf '%s\n' "$_CFG_OUT" | grep -Eq '^[[:space:]]*(set )?/ interface '; then
            "$SR_CLI" -ed --timeout 15000 --post-command "commit now" -- "delete / interface * cmis *" >/dev/null 2>&1 || true
            NEED_STARTUP_SAVE=1
            echo "  - [removed] clean_config: Deleted committed '/ interface * cmis *' entries from running config"
        else
            echo "  - [none] clean_config: No committed '/ interface * cmis *' configuration present"
        fi
    fi
fi

if [ -n "$SR_CLI" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "  - [dry-run] stop_agent: $SR_CLI -d --timeout 10000 -- \"tools system app-management application cmis_agent stop\""
    else
        "$SR_CLI" -d --timeout 10000 -- "tools system app-management application cmis_agent stop" >/dev/null 2>&1 || true
        echo "  - [stopped] stop_agent: Requested cmis_agent stop via app_mgr"
    fi
fi

for _tdir in "${PFX}/sys/kernel/tracing/instances/cmis_agent" "${PFX}/sys/kernel/debug/tracing/instances/cmis_agent"; do
    if [ -d "$_tdir" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            echo "  - [dry-run] cleanup_tracefs: $_tdir"
        else
            [ -f "$_tdir/tracing_on" ] && { echo 0 > "$_tdir/tracing_on" 2>/dev/null || true; }
            [ -f "$_tdir/events/i2c/enable" ] && { echo 0 > "$_tdir/events/i2c/enable" 2>/dev/null || true; }
            [ -f "$_tdir/events/smbus/enable" ] && { echo 0 > "$_tdir/events/smbus/enable" 2>/dev/null || true; }
            rmdir "$_tdir" 2>/dev/null || true
        fi
    fi
done

for _p in \
    "${PFX}/etc/opt/srlinux/appmgr/cmis_agent.yml" \
    "${PFX}/etc/opt/srlinux/cli/plugins/cmis.py" \
    ${PFX}/etc/opt/srlinux/cli/plugins/__pycache__/cmis.*.pyc \
    "${PFX}/etc/opt/srlinux/cli/plugins/cmis-05.2.schema.json" \
    "${PFX}${INSTALL_PREFIX}" \
    "${PFX}/usr/local/bin/cmis" \
    "${PFX}/var/run/srlinux/cmis.sock" \
    "${PFX}/var/lock/cmis-i2c.lock"
do
    if [ -e "$_p" ] || [ -L "$_p" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            echo "  - [dry-run] would remove: $_p"
        else
            rm -rf "$_p"
            echo "  - [removed] $_p"
        fi
    fi
done

if [ -n "$SR_CLI" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "  - [dry-run] reload_app_mgr: $SR_CLI -d --timeout 10000 -- \"tools system app-management application app_mgr reload\""
    else
        "$SR_CLI" -d --timeout 10000 -- "tools system app-management application app_mgr reload" >/dev/null 2>&1 || true
        echo "  - [reloaded] reload_app_mgr: Reloaded app_mgr"
        if [ "$KEEP_CONFIG" -eq 0 ] && [ -f "${PFX}/etc/opt/srlinux/config.json" ]; then
            if grep -Eq "srl_cmis|cmis_agent" "${PFX}/etc/opt/srlinux/config.json" 2>/dev/null; then
                NEED_STARTUP_SAVE=1
            fi
        fi
        if [ "$NEED_STARTUP_SAVE" -eq 1 ] && [ "$KEEP_CONFIG" -eq 0 ]; then
            for _try in 1 2 3 4 5 6 7 8; do
                if "$SR_CLI" -d --timeout 10000 -- "tools system configuration save" >/dev/null 2>&1; then
                    echo "  - [saved] save_startup_config: Updated /etc/opt/srlinux/config.json"
                    break
                fi
                sleep 1
            done
        fi
    fi
fi
