#!/bin/sh
# NanoKVM Sensei — Generate a private Local Root CA (100-year) + trusted HTTPS leaf cert.
#
# Why you need this on iOS/iPadOS:
#   iOS requires a trusted HTTPS certificate for PWA Home Screen icons (WebClip daemon),
#   Screen Wake Lock, and clean HSTS connections without warnings.
#
# Certificate lifetimes:
#   - Root CA:   36500 days (~100 years, effectively indefinite; install once on your devices)
#   - Leaf cert: 824 days by default — the maximum safely accepted by Apple iOS/iPadOS/macOS
#                (Apple's trustd hard-rejects TLS server leaf certs > 825 days, even from
#                user-installed private Root CAs).
#                For non-Apple-only setups (Linux/Windows/Android), you may override:
#                  LEAF_DAYS=36500 ./generate-https-cert.sh <NANOKVM_IP> [HOSTNAME.local]
#
# Usage:
#   ./generate-https-cert.sh <NANOKVM_IP> [HOSTNAME.local] [CA_NAME]
#
# Examples:
#   ./generate-https-cert.sh 192.168.1.50
#   ./generate-https-cert.sh 192.168.1.50 nanokvm.local
#   ./generate-https-cert.sh 10.0.0.50 my-kvm.local "My KVM Local CA"
#
# Outputs:
#   ./ca-keep-private/NanoKVM-RootCA.crt  -> Install on iPhone/iPad/Mac & enable Full Trust
#   ./ca-keep-private/NanoKVM-RootCA.key  -> KEEP PRIVATE on your computer (never upload!)
#   ./upload-to-kvm/server.crt            -> Upload to /root/kvm/ on NanoKVM Pro
#   ./upload-to-kvm/server.key            -> Upload to /root/kvm/ on NanoKVM Pro
#
# Re-running this script reuses the existing 100-year Root CA so renewing server.crt later
# requires zero re-installation on your iPhone/iPad/Mac.

set -eu

BASE_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
CA_DIR="${CA_DIR:-$BASE_DIR/ca-keep-private}"
OUT_DIR="${OUT_DIR:-$BASE_DIR/upload-to-kvm}"
CA_DAYS="${CA_DAYS:-36500}"
LEAF_DAYS="${LEAF_DAYS:-824}"

KVM_IP="${1:-}"
KVM_HOST="${2:-}"
CA_NAME="${3:-NanoKVM Local CA}"

if [ -z "$KVM_IP" ]; then
  echo "Usage: $0 <NANOKVM_IP> [HOSTNAME.local] [CA_NAME]" >&2
  echo "Example: $0 192.168.1.50 nanokvm.local" >&2
  exit 1
fi

# Prefer Homebrew OpenSSL on macOS when present, else system openssl
if [ -x /opt/homebrew/bin/openssl ]; then
  OPENSSL=/opt/homebrew/bin/openssl
elif [ -x /usr/local/bin/openssl ]; then
  OPENSSL=/usr/local/bin/openssl
else
  OPENSSL="$(command -v openssl)"
fi

mkdir -p "$CA_DIR" "$OUT_DIR"
chmod 700 "$CA_DIR"

CA_KEY="$CA_DIR/NanoKVM-RootCA.key"
CA_CRT="$CA_DIR/NanoKVM-RootCA.crt"
CA_CNF="$CA_DIR/ca.cnf"
SRV_CNF="$CA_DIR/server.cnf"
SRV_CSR="$CA_DIR/server.csr"
SRV_KEY="$OUT_DIR/server.key"
SRV_CRT="$OUT_DIR/server.crt"

# 1. Create the Local Root CA once (reused on future renewals)
if [ ! -f "$CA_KEY" ] || [ ! -f "$CA_CRT" ]; then
  cat <<EOF > "$CA_CNF"
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = ${CA_NAME}
O = NanoKVM Local

[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

  echo "Generating ${CA_DAYS}-day (~100-year) Local Root CA (${CA_NAME})..."
  "$OPENSSL" genrsa -out "$CA_KEY" 2048 2>/dev/null
  chmod 600 "$CA_KEY"
  "$OPENSSL" req -x509 -new -nodes -key "$CA_KEY" -sha256 -days "$CA_DAYS" \
    -out "$CA_CRT" -config "$CA_CNF"
  chmod 644 "$CA_CRT"
  echo "Created: $CA_CRT"
else
  echo "Reusing existing Root CA: $CA_CRT"
fi

# 2. Build leaf server OpenSSL config with IP + optional DNS SAN
LEAF_CN="${KVM_HOST:-$KVM_IP}"
SAN_LINES="IP.1 = ${KVM_IP}"
if [ -n "$KVM_HOST" ]; then
  SAN_LINES="${SAN_LINES}
DNS.1 = ${KVM_HOST}"
fi

cat <<EOF > "$SRV_CNF"
[req]
distinguished_name = dn
prompt = no

[dn]
CN = ${LEAF_CN}
O = NanoKVM Local

[v3_server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = @alt_names

[alt_names]
${SAN_LINES}
EOF

# 3. Generate leaf server key (once) and sign leaf cert
#    (824 days by default = Apple's maximum safe <=825-day TLS leaf validity for iOS/iPadOS/macOS)
if [ ! -f "$SRV_KEY" ]; then
  "$OPENSSL" genrsa -out "$SRV_KEY" 2048 2>/dev/null
  chmod 600 "$SRV_KEY"
fi

echo "Signing ${LEAF_DAYS}-day HTTPS leaf cert for ${LEAF_CN}..."
"$OPENSSL" req -new -key "$SRV_KEY" -out "$SRV_CSR" -config "$SRV_CNF"
"$OPENSSL" x509 -req -in "$SRV_CSR" \
  -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
  -out "$SRV_CRT" -days "$LEAF_DAYS" -sha256 \
  -extfile "$SRV_CNF" -extensions v3_server 2>/dev/null
chmod 644 "$SRV_CRT"
rm -f "$SRV_CSR"

"$OPENSSL" verify -CAfile "$CA_CRT" "$SRV_CRT"

echo ""
echo "Ready! (Root CA: ${CA_DAYS} days, Server cert: ${LEAF_DAYS} days)"
echo "  1. Upload server.crt & server.key (in $OUT_DIR) to /root/kvm/ on your NanoKVM Pro."
echo "  2. Install $CA_CRT on your iPhone/iPad (AirDrop or email):"
echo "       Settings -> Profile Downloaded -> Install"
echo "       Settings -> General -> About -> Certificate Trust Settings -> toggle ON (required for PWA icons!)"
echo "  3. Keep $CA_KEY private on this computer (never upload it to the KVM)."
if [ "$LEAF_DAYS" -le 825 ] 2>/dev/null; then
  echo "  Note: Apple iOS/iPadOS/macOS caps TLS leaf certs at 825 days even for private CAs."
  echo "        When renewing in ~2 years, just re-run this script and upload server.crt — your"
  echo "        100-year Root CA stays trusted with no device re-install needed."
  echo "        (For non-Apple-only setups, run with LEAF_DAYS=36500 for a 100-year server cert.)"
fi
