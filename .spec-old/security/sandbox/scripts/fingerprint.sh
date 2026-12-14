#!/bin/sh
# Impressao digital do estado pristino: dump canonico de todas as tabelas
# (lista de tabelas + esquema + linhas por rowid) + listagem dos caminhos gravaveis.
set -u
cd /juice-shop || exit 1
DB=data/juiceshop.sqlite
OUT=/tmp/sbx-fingerprint.txt
: > "$OUT" || exit 1
tables=$(sqlite3 "$DB" "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;") || exit 1
echo "$tables" >> "$OUT"
sqlite3 "$DB" "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name;" >> "$OUT" || exit 1
for t in $tables; do
  echo "== table $t" >> "$OUT"
  sqlite3 -header -separator '|' "$DB" "SELECT * FROM \"$t\" ORDER BY rowid;" >> "$OUT" || exit 1
done
echo "== storage" >> "$OUT"
find data build -mindepth 1 ! -name 'juiceshop.sqlite*' \( -type f -printf 'f %p %s\n' -o -type d -printf 'd %p\n' \) | LC_ALL=C sort >> "$OUT" || exit 1
sha256sum "$OUT" | cut -d' ' -f1
