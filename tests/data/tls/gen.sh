#!/usr/bin/env bash
# Regenerates the P-256 chain fixtures for the verifier tests in src/tls.rs.
# Keys are throwaway; only the DER certificates are kept.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# cert NAME ISSUER CN EXTENSIONS: ISSUER "self" makes a self-signed root.
cert() {
    local name=$1 issuer=$2 cn=$3 ext=$4
    openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/$name.key"
    printf '%b\n' "$ext" >"$tmp/$name.ext"
    openssl req -new -key "$tmp/$name.key" -subj "/CN=$cn" -out "$tmp/$name.csr"
    if [ "$issuer" = self ]; then
        openssl x509 -req -in "$tmp/$name.csr" -signkey "$tmp/$name.key" -sha256 -days 36500 \
            -extfile "$tmp/$name.ext" -out "$tmp/$name.pem"
    else
        openssl x509 -req -in "$tmp/$name.csr" -CA "$tmp/$issuer.pem" -CAkey "$tmp/$issuer.key" \
            -CAcreateserial -sha256 -days 36500 -extfile "$tmp/$name.ext" -out "$tmp/$name.pem"
    fi
    openssl x509 -in "$tmp/$name.pem" -outform der -out "$name.der"
}

CA='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign'
LEAF='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature'

cert root self root "$CA"
cert int-pathlen0 root int-pathlen0 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign'
cert int-no-certsign root int-no-certsign 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature'
cert int-no-basic-constraints root int-no-basic-constraints 'keyUsage=critical,keyCertSign,cRLSign'
cert sub-int int-pathlen0 sub-int "$CA"

# The same root name and key, cross-signed by an RSA root.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/rsa-root.key" -subj /CN=rsa-root \
    -sha256 -days 36500 -out "$tmp/rsa-root.pem" 2>/dev/null
openssl x509 -req -in "$tmp/root.csr" -CA "$tmp/rsa-root.pem" -CAkey "$tmp/rsa-root.key" \
    -CAcreateserial -sha256 -days 36500 -extfile "$tmp/root.ext" -outform der -out root-cross-signed.der

cert other-root self other-root "$CA"
cert other-leaf other-root other-leaf "$LEAF\nsubjectAltName=DNS:other.example"

cert leaf int-pathlen0 leaf "$LEAF\nsubjectAltName=DNS:good.example"
cert wildcard-leaf int-pathlen0 wildcard-leaf "$LEAF\nsubjectAltName=DNS:*.good.example"
cert cn-only-leaf int-pathlen0 good.example "$LEAF"
# CN matches but the DNS SAN does not: the SAN wins.
cert san-mismatch-leaf int-pathlen0 good.example "$LEAF\nsubjectAltName=DNS:other.example"
# An end-entity certificate, and a leaf issued by it.
cert end-entity int-pathlen0 end-entity "$LEAF\nsubjectAltName=DNS:other.example"
cert end-entity-issued-leaf end-entity end-entity-issued-leaf "$LEAF\nsubjectAltName=DNS:good.example"
cert over-pathlen-leaf sub-int over-pathlen-leaf "$LEAF\nsubjectAltName=DNS:good.example"
cert no-certsign-leaf int-no-certsign no-certsign-leaf "$LEAF\nsubjectAltName=DNS:good.example"
cert no-basic-constraints-leaf int-no-basic-constraints no-basic-constraints-leaf "$LEAF\nsubjectAltName=DNS:good.example"
cert ca-leaf int-pathlen0 ca-leaf "$CA\nsubjectAltName=DNS:good.example"
