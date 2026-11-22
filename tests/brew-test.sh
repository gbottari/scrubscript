#!/usr/bin/env bash
# Installs the Homebrew formula in packaging/homebrew from a tarball of this tree, through
# a throwaway local tap, then audits it and runs its test block. The formula and the tap
# are removed at the end; the dependencies the install brought (gitleaks, age, a Python)
# stay installed. Needs brew.
set -u
here=$(cd "$(dirname "$0")/.." && pwd); fail=0
command -v brew > /dev/null || { echo "brew is not on PATH"; exit 1; }
tmp=$(cd "$(mktemp -d)" && pwd -P)
tap=scrubscript-test/local
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ENV_HINTS=1
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

if brew list --formula scrubscript > /dev/null 2>&1; then
    echo "scrubscript is already installed with brew; uninstall it first"; exit 1
fi
# tap-new turns on Homebrew's developer mode; it is turned off again if it was off.
developer=$(brew developer)
cleanup() {
    brew uninstall --formula "$tap/scrubscript" > /dev/null 2>&1
    brew untap "$tap" > /dev/null 2>&1
    case $developer in *disabled*) brew developer off > /dev/null 2>&1 ;; esac
    rm -rf "$tmp"
}
trap cleanup EXIT

# The release tarball holds the whole tree; the formula installs only these.
version=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$here/scrubscript.py")
mkdir "$tmp/scrubscript-$version"
cp "$here/scrubscript.py" "$here/LICENSE" "$here/README.md" "$tmp/scrubscript-$version/"
tar -czf "$tmp/scrubscript-$version.tar.gz" -C "$tmp" "scrubscript-$version"
sha=$( (sha256sum 2> /dev/null || shasum -a 256) < "$tmp/scrubscript-$version.tar.gz" | cut -d' ' -f1)

brew tap-new --no-git "$tap" > /dev/null || { echo "FAIL a local tap is created"; exit 1; }
formula="$(brew --repository "$tap")/Formula/scrubscript.rb"
sed -e "s|^  url \".*\"|  url \"file://$tmp/scrubscript-$version.tar.gz\"|" \
    -e "s|^  sha256 \".*\"|  sha256 \"$sha\"|" "$here/packaging/homebrew/scrubscript.rb" > "$formula"

if brew install --formula "$tap/scrubscript" > "$tmp/install.log" 2>&1; then ok "the formula installs"
else bad "the formula installs: $(tail -20 "$tmp/install.log")"; exit 1; fi
for dep in gitleaks age; do
    brew list --formula "$dep" > /dev/null 2>&1 && ok "it brings $dep" || bad "it brings $dep"
done
if brew test "$tap/scrubscript" > "$tmp/test.log" 2>&1; then ok "its test block passes"
else bad "its test block passes: $(tail -20 "$tmp/test.log")"; fi
if brew audit --strict --formula "$tap/scrubscript" > "$tmp/audit.log" 2>&1; then ok "brew audit --strict passes"
else bad "brew audit --strict passes: $(cat "$tmp/audit.log")"; fi
[ "$(brew --prefix)/bin/scrubscript" -ef "$(brew --prefix scrubscript)/libexec/scrubscript.py" ] \
    && ok "the scrubscript command is linked" || bad "the scrubscript command is linked"

[ $fail = 0 ] && echo "all passed" || exit 1
