#!/bin/sh
# Makes the OpenSSL vectors in this folder. Regular tests only read them, so they need no OpenSSL.
# Made with OpenSSL 3.6.4. Run from this folder: sh make.sh [path to openssl]
#
# Signatures and certificates are randomised, so running this again changes the files.
set -eu
O=${1:-/opt/homebrew/opt/openssl@3.6/bin/openssl}
SECRET=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f # Test key. Never use it.
KEY=$(mktemp)
trap 'rm -f "$KEY"' EXIT

# The key in the form of RFC 5915, without its public part. OpenSSL works that out.
printf '30310201010420%sa00a06082a8648ce3d030107' $SECRET | xxd -r -p | $O pkey -inform DER -out "$KEY"
$O pkey -in "$KEY" -pubout -outform DER | tail -c 64 > public.bin
printf 'Signed by OpenSSL with P-256' > message.bin

$O dgst -sha256 -sign "$KEY" -out signature.der message.bin

$O req -x509 -new -key "$KEY" -sha256 -config certificates.cnf -extensions issuer -subj "/CN=OpenSSL issuer" \
  -not_before 20261221000000Z -not_after 20271220000000Z -outform DER -out issuer.der
$O req -x509 -new -key "$KEY" -sha256 -config certificates.cnf -extensions site -subj "/CN=shop.example" \
  -not_before 20261221000000Z -not_after 20271220000000Z -outform DER -out site.der
$O req -x509 -new -key "$KEY" -sha256 -config certificates.cnf -extensions authority -subj "/CN=OpenSSL authority" \
  -not_before 20261221000000Z -not_after 20271220000000Z -outform DER -out authority.der
