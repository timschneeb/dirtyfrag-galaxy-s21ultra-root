#!/system/bin/sh
# ksudshim: manager'in libksud.so yerine cagirdigi uyumluluk katmani.
# Cagrilma: sh ksudshim.sh <ksud argumanlari>  (getKsuDaemonPath remap)
# Neden: root sh'den /data binary exec = DEFEX oldurur; sh script okumak
# guvenli. Tum agir is mrun.sh'de; burada CLI yuzeyi + JSON uretimi.
# NOT: "debug su" (libsu root-shell kurulumu) -> gercek sh'e exec olur,
# boylece libsu saglikli root shell'e duser (bypass grant ile root'lu).
MODDIR=/data/adb/modules
MRUN=/data/adb/ksu/mrun.sh

# Same bundled-busybox PATH fallback as mrun.sh: module action/update
# scripts need wget/xz/unxz even though stock GXDH PATH lacks them.
_KS_SBB=/data/adb/ksu/bin/busybox
_KS_SBBAPPS=/data/adb/ksu/busybox-bin
setup_busybox_path() {
    [ -x "$_KS_SBB" ] || return 0
    if [ ! -x "$_KS_SBBAPPS/wget" ] || [ ! -x "$_KS_SBBAPPS/xz" ] || [ ! -x "$_KS_SBBAPPS/unxz" ]; then
        _ks_sbbtmp="$_KS_SBBAPPS.new.$$"
        rm -rf "$_ks_sbbtmp" 2>/dev/null
        if mkdir -p "$_ks_sbbtmp" 2>/dev/null && \
            "$_KS_SBB" --install -s "$_ks_sbbtmp" >/dev/null 2>&1; then
            rm -rf "$_KS_SBBAPPS" 2>/dev/null
            mv "$_ks_sbbtmp" "$_KS_SBBAPPS" 2>/dev/null || rm -rf "$_ks_sbbtmp" 2>/dev/null
        else
            rm -rf "$_ks_sbbtmp" 2>/dev/null
        fi
    fi
    case ":${PATH:-}:" in
        *":$_KS_SBBAPPS:"*) ;;
        *) PATH="${PATH:+$PATH:}$_KS_SBBAPPS"; export PATH ;;
    esac
}
setup_busybox_path

log() { echo "ksudshim: $1"; }

# --- module.prop helper (installer.sh ile ayni semantik) ---
grep_prop() { # $1=key $2=file
    grep -m1 "^$1=" "$2" 2>/dev/null | cut -d= -f2- | head -1
}

json_escape() {
    # stdin -> JSON string (tirnak + ters slash + newline kacar)
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e ':a;N;$!ba;s/\n/\\n/g'
}

module_json() {
    # $1 = module dir -> tek JSON objesi basar
    d="$1"
    p="$d/module.prop"
    [ -f "$p" ] || return 1
    id=$(grep_prop id "$p")
    [ -z "$id" ] && id=$(basename "$d")
    name=$(grep_prop name "$p" | json_escape)
    author=$(grep_prop author "$p" | json_escape)
    [ -z "$author" ] && author="Unknown"
    version=$(grep_prop version "$p" | json_escape)
    [ -z "$version" ] && version="Unknown"
    versionCode=$(grep_prop versionCode "$p")
    case "$versionCode" in ''|*[!0-9]*) versionCode=0 ;; esac
    description=$(grep_prop description "$p" | json_escape)
    if [ -f "$d/disable" ]; then enabled=false; else enabled=true; fi
    if [ -f "$d/update" ]; then update=true; else update=false; fi
    if [ -f "$d/remove" ]; then remove=true; else remove=false; fi
    updateJson=$(grep_prop updateJson "$p" | json_escape)
    if [ -d "$d/webroot" ]; then web=true; else web=false; fi
    if [ -f "$d/action.sh" ]; then action=true; else action=false; fi
    meta=$(grep_prop metamodule "$p")
    if [ "$meta" = "1" ] || [ "$meta" = "true" ]; then metamodule=true; else metamodule=false; fi
    printf '{"id":"%s","name":"%s","author":"%s","version":"%s","versionCode":%d,"description":"%s","enabled":%s,"update":%s,"remove":%s,"updateJson":"%s","web":%s,"action":%s,"metamodule":%s}' \
        "$id" "$name" "$author" "$version" "$versionCode" "$description" \
        "$enabled" "$update" "$remove" "$updateJson" "$web" "$action" "$metamodule"
}

cmd_module_list() {
    first=1
    printf '['
    for mod in "$MODDIR"/*; do
        [ -d "$mod" ] || continue
        obj=$(module_json "$mod") || continue
        [ "$first" = 1 ] || printf ','
        printf '%s' "$obj"
        first=0
    done
    printf ']\n'
}

cmd_module_install() {
    # $1 = zip ya da acilmis dizin (manager Java ile acar)
    # mrun install/install-dir kurulum sonunda mount-one cagirir; burada
    # tekrar mounts cagirmak bind'lari ust uste yigin haline getirir.
    if [ -d "$1" ]; then
        sh "$MRUN" install-dir "$1" "$2" || return 1
    else
        sh "$MRUN" install "$1" || return 1
    fi
}

cmd_module_toggle() {
    # $1 = enable|disable, $2 = id
    id="$2"
    [ -d "$MODDIR/$id" ] || { log "not found: $id"; return 1; }
    if [ "$1" = "disable" ]; then
        touch "$MODDIR/$id/disable" && log "- Disabled $id"
    else
        rm -f "$MODDIR/$id/disable" && log "- Enabled $id"
    fi
}

cmd_module_action() {
    # $1 = id: action.sh'i calistir, ciktiyi akit
    id="$1"
    [ -f "$MODDIR/$id/action.sh" ] || { log "no action.sh: $id"; return 1; }
    sh "$MODDIR/$id/action.sh" 2>&1
}

case "$1" in
    debug)
        # libsu root-shell kurulumu: gercek interaktif sh ol
        # (bypass grant ile root'lu; libsu saglikli shell gorur)
        exec /system/bin/sh
        ;;
    module)
        case "$2" in
            list) cmd_module_list ;;
            install) shift 2; cmd_module_install "$1" ;;
            install-dir) shift 2; sh "$MRUN" install-dir "$1" "$2" ;;
            uninstall) shift 2; sh "$MRUN" uninstall "$1" ;;
            enable) cmd_module_toggle enable "$3" ;;
            disable) cmd_module_toggle disable "$3" ;;
            undo-uninstall) rm -f "$MODDIR/$3/remove" && log "- Undo uninstall $3" ;;
            action) cmd_module_action "$3" ;;
            config)
                log "module config not supported yet"
                return 1
                ;;
            *)
                log "unknown module command: $2"
                return 1
                ;;
        esac
        ;;
    install)
        # DFRoot: ManagerBootstrap already deploys libadbroot.so natively.
        # Accept ksud's legacy install call and optionally refresh the copy.
        shift
        lib=""
        if [ "$1" = "--libadbroot" ] && [ -n "$2" ]; then
            lib="$2"
        fi
        if [ -n "$lib" ] && [ -f "$lib" ]; then
            mkdir -p /data/adb/ksu/lib 2>/dev/null
            if cp "$lib" /data/adb/ksu/lib/libadbroot.so 2>/dev/null; then
                chmod 755 /data/adb/ksu/lib/libadbroot.so 2>/dev/null
                log "- libadbroot.so installed"
            else
                log "- libadbroot.so left to ManagerBootstrap"
            fi
        else
            log "- userland install handled by ManagerBootstrap"
        fi
        ;;
    feature)
        case "$2" in
            save)
                # Preferences are persisted by the manager; live feature
                # values are applied through the KSU driver ioctls.
                exit 0
                ;;
            *)
                # Runtime feature get/set is done by the manager natively.
                log "feature command handled by manager: $2"
                exit 0
                ;;
        esac
        ;;
    sepolicy|boot-restore|uninstall|resetprop|debug|su)
        log "not supported: $1"
        return 1
        ;;
    *)
        log "unknown command: $1"
        return 1
        ;;
esac
