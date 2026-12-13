#!/bin/sh
# Install only for the current desktop user; does not need root.
set -eu
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
install_root="${XDG_DATA_HOME:-$HOME/.local/share}/waymark"
applications_dir="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
icons_dir="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"
bin_dir="$HOME/.local/bin"
mkdir -p "$install_root" "$applications_dir" "$icons_dir" "$bin_dir"
install -m 755 "$source_dir/waymark" "$bin_dir/waymark"
install -m 644 "$source_dir/LICENSE" "$install_root/LICENSE"
install -m 644 "$source_dir/NOTICE.md" "$install_root/NOTICE.md"
install -m 644 "$source_dir/io.waymark.monitor.svg" "$icons_dir/io.waymark.monitor.svg"
# Desktop files decode string escapes before command-line quoting. The shell
# program is constant; the executable path is passed only as a positional
# argument. This also handles % and = in paths that launchers reject as the
# first executable word.
python3 - "$bin_dir/waymark" "$applications_dir/io.waymark.monitor.desktop" <<'PY'
import pathlib, sys
def quote_exec(value):
    value = value.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$").replace("%", "%%")
    value = value.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return '"' + value + '"'

content = "[Desktop Entry]\nType=Application\nName=Waymark\nComment=Local activity monitor\n"
command = ["/bin/sh", "-c", 'exec "$1"', "waymark", sys.argv[1]]
content += "Exec=" + " ".join(quote_exec(value) for value in command) + "\n"
content += "Icon=io.waymark.monitor\nTerminal=false\nCategories=System;Monitor;\nStartupWMClass=io.waymark.monitor\n"
pathlib.Path(sys.argv[2]).write_text(content, encoding="utf-8")
PY
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$applications_dir" || true
fi
printf 'Installed Waymark. Launch it from your application menu or %s/waymark\n' "$bin_dir"
