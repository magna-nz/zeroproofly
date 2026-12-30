#!/bin/sh
# new-secrets.sh <host>
# Makes everything that is secret, once, and writes it to .env beside this file: what your site's server sends to read a result, the store's
# password, and the service's own key for your host. Needs Docker and openssl. Keep .env out of source control and backups that others read.
set -eu
cd "$(dirname "$0")"
host=${1:?"Give the host of your site, such as shop.example"}
if [ -e .env ]; then
    echo ".env is there already. To start again, remove it first. Your site then needs the new secret, and the store's volume must be removed too." >&2
    exit 1
fi

# Everything is made before anything is written, so that a step that fails writes nothing.
secret=$(openssl rand -base64 32)
password=$(openssl rand -hex 32)
# The image's own command makes the key. The four names are set here only so that Compose can read compose.yaml before .env is there.
key=$(ZEROPROOFLY_SECRET=- ZEROPROOFLY_REDIS_PASSWORD=- ZEROPROOFLY_KEY=- ZEROPROOFLY_CERTIFICATE=- docker compose run --rm --no-deps -T verifier new-key "$host")
value() { printf '%s\n' "$key" | sed -n "s/^ZeroProofly__Verifier__$1=//p"; }
for made in "$secret" "$password" "$(value Key)" "$(value Certificate)"; do
    [ -n "$made" ] || { echo "A secret could not be made, so nothing was written. Check that openssl and the image are there." >&2; exit 1; }
done

# Written under another name and then renamed, so that .env is whole or not there.
umask 077
new=.env.new
trap 'rm -f "$new"' EXIT
trap 'exit 1' HUP INT TERM
{
    echo "# Made by new-secrets.sh for $host. Everything here is secret but the certificate."
    echo "# What your site's server sends to read a result. Give it to your site, and to nothing else."
    echo "ZEROPROOFLY_SECRET=$secret"
    echo "# The store's password. Letters and digits only."
    echo "ZEROPROOFLY_REDIS_PASSWORD=$password"
    printf '%s\n' "$key" | sed -n '/^#/p'
    echo "ZEROPROOFLY_KEY=$(value Key)"
    echo "ZEROPROOFLY_CERTIFICATE=$(value Certificate)"
} > "$new"
mv "$new" .env
echo "Wrote .env. Next: docker compose run --rm --no-deps verifier check"
