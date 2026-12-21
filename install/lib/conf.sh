#!/usr/bin/env bash
# Read and edit install/proteus.conf for the wizard. The file is a shell
# fragment that people also edit by hand, so an edit changes only the values it
# was asked to change and leaves every other line, comments included, alone.

# conf_get <file> <key>: the value a source of <file> would give <key>, or nothing.
conf_get() {
    [[ -r "$1" ]] || return 0
    # shellcheck source=/dev/null
    ( unset "$2"; set +eu; source "$1" >/dev/null 2>&1; printf '%s' "${!2}" )
}

# conf_set <file> <key> <value>: replace the value on the key's active line,
# keeping a comment that follows it, or append the key when it has none. A value
# with characters the shell would interpret is quoted, because the installer
# sources this file as root.
conf_set() {
    local file=$1 key=$2 value=$3 want=$3 tmp before
    [[ "$(conf_get "$file" "$key")" == "$value" && -n "$value" ]] && return 0
    [[ "$value" =~ ^[A-Za-z0-9_./:-]*$ ]] || value=$(printf '%q' "$value")
    tmp=$(mktemp "$file.XXXXXX") || return 1
    before=$(cat "$file"; printf x)
    if KEY=$key VALUE=$value awk '
        BEGIN { key = ENVIRON["KEY"]; value = ENVIRON["VALUE"] }
        $0 ~ "^[ \t]*(export[ \t]+)?" key "=" {
            match($0, "^[ \t]*(export[ \t]+)?" key "=")
            head = substr($0, 1, RLENGTH); rest = substr($0, RLENGTH + 1)
            sub(/^("([^"\\]|\\.)*"|\047[^\047]*\047|\\.|[^ \t"\047\\])*/, "", rest)
            print head value rest; found = 1; next
        }
        { print }
        END { if (!found) print key "=" value }' "$file" > "$tmp" \
        && cat "$tmp" > "$file"; then
        rm -f "$tmp"
        # A value the pattern above cannot delimit, such as $(...), would leave
        # its tail behind. Put the file back and say so.
        [[ "$(conf_get "$file" "$key")" == "$want" ]] && return 0
        printf '%s' "${before%x}" > "$file"; return 1
    fi
    rm -f "$tmp"; return 1
}

# conf_backup <file>: copy the file next to itself and print the copy's name.
conf_backup() {
    local copy
    copy="$1.bak-$(date +%Y%m%d%H%M%S)"
    cp -p "$1" "$copy" && printf '%s' "$copy"
}
