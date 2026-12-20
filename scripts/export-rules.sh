#!/bin/bash
# Copia le regole YARA da Sources/supertimor/Rules.swift in rules/supertimor.yar: è il file che
# `supertimor update` scarica da GitHub. Ricordati di aumentare «// version:» quando cambi le regole.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -I - <<'PY'
s = open("Sources/supertimor/Rules.swift").read()
open("rules/supertimor.yar", "w").write(s.split('#"""', 1)[1].rsplit('"""#', 1)[0].lstrip("\n"))
PY
if command -v yarac >/dev/null; then yarac rules/supertimor.yar /dev/null && echo "rules/supertimor.yar aggiornato e verificato"; fi
