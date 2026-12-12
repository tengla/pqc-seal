#!/bin/sh
# Regenerates the test fixtures in this directory. See README.md.
# It needs OpenSSL 3.5 or later, and Go.
set -eu
cd "$(dirname "$0")"

# ML-KEM-768, with the private key in each of its three PKCS#8 encodings.
# OpenSSL writes seed and expanded key together unless told otherwise.
openssl genpkey -algorithm ML-KEM-768 -out mlkem768-private.pem
openssl pkey -in mlkem768-private.pem -pubout -out mlkem768-public.pem
openssl pkey -in mlkem768-private.pem -provparam ml-kem.output_formats=seed-only -out mlkem768-private-seed-only.pem
openssl pkey -in mlkem768-private.pem -provparam ml-kem.output_formats=priv-only -out mlkem768-private-expanded-only.pem

openssl genpkey -algorithm ML-KEM-1024 -out mlkem1024-private.pem
openssl pkey -in mlkem1024-private.pem -pubout -out mlkem1024-public.pem

# Hybrid: an ML-KEM-768 key followed by an X25519 key.
openssl genpkey -algorithm ML-KEM-768 -out hybrid-private.pem
openssl pkey -in hybrid-private.pem -pubout -out hybrid-public.pem
openssl genpkey -algorithm X25519 -out x25519.pem
openssl pkey -in x25519.pem -pubout >> hybrid-public.pem
cat x25519.pem >> hybrid-private.pem
rm x25519.pem

openssl genpkey -algorithm ML-DSA-65 -out signing-private.pem
openssl pkey -in signing-private.pem -pubout -out signing-public.pem

# Files encrypted to those keys; the last one is also signed.
encrypt() { go run ../../../cmd/encrypt "$@"; }
printf 'attack at dawn\n' | encrypt -key mlkem768-public.pem > mlkem768.pqs
printf 'attack at dawn\n' | encrypt -key mlkem1024-public.pem > mlkem1024.pqs
printf 'attack at dawn\n' | encrypt -key hybrid-public.pem > hybrid.pqs
printf 'attack at dawn\n' | encrypt -key hybrid-public.pem -sign signing-private.pem > hybrid-signed.pqs
