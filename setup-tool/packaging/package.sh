#!/bin/sh
# Zabalí sestavený isds-setup pro vydání: package.sh <target> <binárka> <výstupní složka>
#   macOS:   isds-setup-<target>.app.zip (aplikace na dvojklik) a isds-setup-<target>.tar.gz (samotný program)
#   Linux:   isds-setup-<target>.tar.gz s programem, souborem .desktop a skriptem nainstalovat.sh
#   Windows: isds-setup-<target>.zip (dvojklik na isds-setup.exe otevře okno)
set -eu
target=$1; bin=$2; out=$3
here=$(cd "$(dirname "$0")" && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$here/../Cargo.toml" | head -1)
mkdir -p "$out"; out=$(cd "$out" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
case "$target" in
  *-apple-darwin)
    app="$work/isds-setup.app"
    mkdir -p "$app/Contents/MacOS"
    install -m 755 "$bin" "$app/Contents/MacOS/isds-setup"
    sed "s/@VERSION@/$version/g" "$here/Info.plist.in" > "$app/Contents/Info.plist"
    plutil -lint "$app/Contents/Info.plist" >/dev/null
    # Ad-hoc podpis celé aplikace; po pořízení Apple Developer ID se nahradí podpisem Developer ID a notarizací.
    codesign --force --deep --sign - --options runtime "$app"
    codesign --verify --strict "$app"
    ditto -c -k --keepParent "$app" "$out/isds-setup-$target.app.zip"
    install -m 755 "$bin" "$work/isds-setup"
    tar -C "$work" -czf "$out/isds-setup-$target.tar.gz" isds-setup ;;
  *-linux-*)
    d="$work/isds-setup-$target"; mkdir -p "$d"
    install -m 755 "$bin" "$d/isds-setup"
    install -m 644 "$here/isds-setup.desktop" "$d/isds-setup.desktop"
    install -m 755 "$here/nainstalovat.sh" "$d/nainstalovat.sh"
    tar -C "$d" -czf "$out/isds-setup-$target.tar.gz" isds-setup isds-setup.desktop nainstalovat.sh ;;
  *-windows-*)
    cp "$bin" "$work/isds-setup.exe"
    (cd "$work" && 7z a -tzip -bso0 "$out/isds-setup-$target.zip" isds-setup.exe 2>/dev/null || zip -q "$out/isds-setup-$target.zip" isds-setup.exe) ;;
  *) echo "Neznámý cíl $target" >&2; exit 2 ;;
esac
