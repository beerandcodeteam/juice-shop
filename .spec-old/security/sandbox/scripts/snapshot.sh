#!/bin/sh
# Snapshot pristino: copia consistente do SQLite (API de backup) para o volume snapshot.
set -u
cd /juice-shop || exit 1
rm -f /sandbox-snapshot/pristine.sqlite.tmp
sqlite3 data/juiceshop.sqlite ".backup /sandbox-snapshot/pristine.sqlite.tmp" || exit 1
mv /sandbox-snapshot/pristine.sqlite.tmp /sandbox-snapshot/pristine.sqlite || exit 1
