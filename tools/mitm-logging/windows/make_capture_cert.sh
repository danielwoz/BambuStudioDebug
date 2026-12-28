#!/usr/bin/env bash
# Generate a capture CA and a leaf cert for api.bambulab.com.
# Usage: make_capture_cert.sh <out-dir> [cn]
# Writes ca.crt, ca.cer (DER for certutil), ca.key, leaf.crt, leaf.key; keys are 0600.
# Runtime credentials: keep the directory private and never commit it.
set -euo pipefail
OUT="${1:?out-dir required}"
CN="${2:-api.bambulab.com}"
mkdir -p "$OUT"
chmod 700 "$OUT"
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
  -keyout "$OUT/ca.key" -out "$OUT/ca.crt" \
  -subj "/CN=OBN Wire Capture CA" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -sha256 \
  -keyout "$OUT/leaf.key" -out "$OUT/leaf.csr" \
  -subj "/CN=$CN" >/dev/null 2>&1
cat > "$OUT/leaf.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$CN
EOF
openssl x509 -req -in "$OUT/leaf.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" \
  -CAcreateserial -out "$OUT/leaf.crt" -days 365 -sha256 \
  -extfile "$OUT/leaf.ext" >/dev/null 2>&1
openssl x509 -in "$OUT/ca.crt" -outform DER -out "$OUT/ca.cer"
rm -f "$OUT/leaf.csr" "$OUT/leaf.ext" "$OUT/ca.srl"
chmod 600 "$OUT/ca.key" "$OUT/leaf.key"
echo "capture cert written to $OUT"
