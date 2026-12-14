#!/bin/sh
# Restaura o banco pristino e esvazia o restante do diretorio gravavel data/.
set -u
cd /juice-shop || exit 1
test -f /sandbox-snapshot/pristine.sqlite || { echo "snapshot ausente" >&2; exit 1; }
sqlite3 data/juiceshop.sqlite ".restore /sandbox-snapshot/pristine.sqlite" || exit 1
rm -f data/juiceshop.sqlite-journal data/juiceshop.sqlite-wal data/juiceshop.sqlite-shm
# tudo que nao e o banco nem o bind do codigo-fonte sai
find data -mindepth 1 -maxdepth 1 ! -name juiceshop.sqlite ! -name datacreator.ts -exec rm -rf {} + || exit 1
