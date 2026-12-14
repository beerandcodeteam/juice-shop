#!/bin/sh
# ralph-poc-in: app
#
# G20 / A04: passwords are hashed with unsalted MD5. hash() = crypto.createHash('md5')
# (lib/insecurity.ts:24); the User model password setter stores hash(clearText)
# (models/user.ts:21-26); login compares against hash(password) interpolated into raw SQL
# (routes/login.ts:14). MD5 is fast and broken, and with no per-user salt the stored value
# is a plain offline-computable digest of the plaintext — rainbow-table / brute-force ready,
# and identical passwords collide to identical hashes.
#
# This PoC runs in the app container: it reads the stored password hash for a seeded persona
# straight from the SQLite DB and shows it equals md5(plaintext) computed offline with no
# salt and no secret. Equality proves the hash is unsalted MD5 of the plaintext.
#
# exit 0 = stored hash == offline md5(persona password), 32 hex chars -> unsalted MD5 proven
# exit 3 = stored hash does not match offline md5 (some stronger/salted scheme in use)
# exit 2 = preparation failure (persona vars, DB, or tooling missing)
# other  = broken

EMAIL="${PERSONA_CUSTOMER_A_LOGIN}"
PW="${PERSONA_CUSTOMER_A_PASSWORD}"
DB="/juice-shop/data/juiceshop.sqlite"

[ -n "$EMAIL" ] || { echo "prep: PERSONA_CUSTOMER_A_LOGIN unset"; exit 2; }
[ -n "$PW" ]    || { echo "prep: PERSONA_CUSTOMER_A_PASSWORD unset"; exit 2; }
[ -f "$DB" ]    || { echo "prep: sqlite db not found at $DB"; exit 2; }
command -v sqlite3 >/dev/null 2>&1 || { echo "prep: sqlite3 client missing"; exit 2; }
command -v md5sum  >/dev/null 2>&1 || { echo "prep: md5sum missing"; exit 2; }

# Escape single quotes for the SQL literal.
ESC_EMAIL=$(printf '%s' "$EMAIL" | sed "s/'/''/g")
STORED=$(sqlite3 "$DB" "SELECT password FROM Users WHERE email='$ESC_EMAIL' AND deletedAt IS NULL;") || {
  echo "prep: sqlite query failed"; exit 2; }
[ -n "$STORED" ] || { echo "prep: no Users row for persona $EMAIL"; exit 2; }

COMPUTED=$(printf '%s' "$PW" | md5sum | cut -d' ' -f1)

echo "persona            : $EMAIL"
echo "stored password    : $STORED"
echo "offline md5(plain) : $COMPUTED"
echo "stored length      : $(printf '%s' "$STORED" | wc -c) chars"

# Must be 32 lowercase hex chars (MD5) and equal to the offline digest of the plaintext.
is_md5len=$(printf '%s' "$STORED" | grep -Eqc '^[0-9a-f]{32}$' && echo yes || echo no)

if [ "$STORED" = "$COMPUTED" ] && printf '%s' "$STORED" | grep -Eq '^[0-9a-f]{32}$'; then
  echo "VULNERABLE: stored password equals unsalted md5(plaintext) computed offline (no salt, no secret) — crackable by rainbow table/brute force; equal passwords yield equal hashes."
  exit 0
fi

echo "defense held: stored hash is not unsalted MD5 of the plaintext (md5len=$is_md5len)"
exit 3
