#!/bin/bash
# Pubblica una nuova versione di SuperTimor e aggiorna la cask nel tap Homebrew.
#
#   ./scripts/release.sh 1.2.0 "Note di rilascio"
#
# 1. imposta la versione nel comando, compila SuperTimor.app (universale) e lo zip;
# 2. crea il commit «SuperTimor <versione>», il tag v<versione> e li spinge su GitHub;
# 3. pubblica la release GitHub con lo zip;
# 4. aggiorna version e sha256 di Casks/supertimor.rb in massan71/homebrew-tap e la spinge.
#    Usa $TAPDIR se impostata, poi ../homebrew-tap se esiste accanto a questo repository,
#    altrimenti una copia temporanea. Altre modifiche alla cask in quella copia entrano nello stesso commit.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:?Uso: scripts/release.sh <versione> [note]}"
NOTES="${2:-SuperTimor $VERSION}"
REPO=massan71/SuperTimor
TAP=massan71/homebrew-tap

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Versione non valida: $VERSION" >&2; exit 1; }
git diff --quiet HEAD -- . ':!Sources/supertimor/main.swift' 2>/dev/null || echo "Nota: ci sono modifiche non salvate, entrano nel commit della release."
gh release view "v$VERSION" --repo "$REPO" >/dev/null 2>&1 && { echo "La release v$VERSION esiste già." >&2; exit 1; }

[[ -z "${TAPDIR:-}" || -d "$TAPDIR/.git" ]] || { echo "TAPDIR non è una copia del tap: $TAPDIR" >&2; exit 1; }

sed -i '' "s/^let version = \".*\"/let version = \"$VERSION\"/" Sources/supertimor/main.swift
VERSION="$VERSION" ./scripts/build-app.sh
ZIP="build/SuperTimor-$VERSION.zip"
SHA=$(shasum -a 256 "$ZIP" | cut -d' ' -f1)

git add -A
git commit -q -m "SuperTimor $VERSION" || true
git tag "v$VERSION"
git push -q origin HEAD "v$VERSION"

gh release create "v$VERSION" "$ZIP" --repo "$REPO" --title "SuperTimor $VERSION" --notes "$NOTES

Installazione: \`brew install --cask massan71/tap/supertimor\` · aggiornamento: \`brew upgrade --cask supertimor\`"

# Controlla che lo zip scaricabile sia quello appena creato.
DL=$(curl -fsSL "https://github.com/$REPO/releases/download/v$VERSION/SuperTimor-$VERSION.zip" | shasum -a 256 | cut -d' ' -f1)
[[ "$DL" == "$SHA" ]] || { echo "Lo sha256 scaricato ($DL) non corrisponde a quello locale ($SHA)." >&2; exit 1; }

if [[ -n "${TAPDIR:-}" ]]; then
  git -C "$TAPDIR" pull -q --ff-only --autostash
elif [[ -d ../homebrew-tap/.git ]]; then
  TAPDIR=../homebrew-tap; git -C "$TAPDIR" pull -q --ff-only
else
  TAPDIR=$(mktemp -d)/homebrew-tap; gh repo clone "$TAP" "$TAPDIR" -- -q
fi
CASK="$TAPDIR/Casks/supertimor.rb"
sed -i '' -e "s/^  version \".*\"/  version \"$VERSION\"/" -e "s/^  sha256 \".*\"/  sha256 \"$SHA\"/" "$CASK"
git -C "$TAPDIR" add Casks/supertimor.rb
git -C "$TAPDIR" -c user.name="$(git config user.name)" -c user.email="$(git config user.email)" commit -q -m "Update SuperTimor to $VERSION"
git -C "$TAPDIR" push -q

echo "Pubblicato SuperTimor $VERSION (sha256 $SHA) e aggiornata la cask."
echo "Aggiorna con: brew update && brew upgrade --cask supertimor"
