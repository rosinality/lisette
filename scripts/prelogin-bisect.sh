#!/usr/bin/env bash
# Finds which request header makes bitwarden.com's prelogin return the
# account's real KDF settings instead of the default (unknown-account) ones.
# Read-only: prelogin only, no login attempt. Prints only the KDF answer.
#
# usage: bash scripts/prelogin-bisect.sh <email> [browser-device-identifier]
set -euo pipefail

email="${1:?usage: $0 <email> [browser-device-identifier]}"
browser_device="${2:-}"
url="https://vault.bitwarden.com/identity/accounts/prelogin/password"
body=$(printf '{"email":"%s"}' "$email")
random_device=$(uuidgen | tr 'A-Z' 'a-z')

probe() {
  local label="$1"; shift
  local answer
  answer=$(curl -s -X POST "$url" -H 'Content-Type: application/json; charset=utf-8' \
    -H 'Accept: application/json' "$@" --data "$body" |
    sed -E 's/.*"kdf":([0-9]+).*"kdfIterations":([0-9]+).*/kdf=\1 iterations=\2/')
  printf '%-48s %s\n' "$label" "$answer"
}

web=(-H 'Bitwarden-Client-Name: web' -H 'Bitwarden-Client-Version: 2026.11.0' -H 'Device-Type: 9')
origin=(-H 'Origin: https://vault.bitwarden.com' -H 'Referer: https://vault.bitwarden.com/')

if [ "${ROUND:-1}" = 2 ]; then
  desktop=(-H 'Bitwarden-Client-Name: desktop' -H 'Bitwarden-Client-Version: 2026.11.0' -H 'Device-Type: 7')
  probe "a origin only (no client headers)" -H 'Origin: https://vault.bitwarden.com'
  probe "b referer only (no client headers)" -H 'Referer: https://vault.bitwarden.com/'
  probe "c web headers + origin" "${web[@]}" -H 'Origin: https://vault.bitwarden.com'
  probe "d web headers + referer" "${web[@]}" -H 'Referer: https://vault.bitwarden.com/'
  probe "e desktop identity + origin" "${desktop[@]}" -H 'Origin: https://vault.bitwarden.com'
  probe "f desktop identity + origin + device id" "${desktop[@]}" -H "Device-Identifier: $random_device" -H 'Origin: https://vault.bitwarden.com'
  probe "g desktop identity + origin/referer + device id" "${desktop[@]}" -H "Device-Identifier: $random_device" "${origin[@]}"
  probe "h control: round-1 line 4 again" "${web[@]}" -H "Device-Identifier: $random_device" "${origin[@]}"
  probe "i control: round-1 line 4 again" "${web[@]}" -H "Device-Identifier: $random_device" "${origin[@]}"
  exit 0
fi
probe "1 plain"
probe "2 web client headers" "${web[@]}"
probe "3 + new random Device-Identifier" "${web[@]}" -H "Device-Identifier: $random_device"
probe "4 + origin/referer" "${web[@]}" -H "Device-Identifier: $random_device" "${origin[@]}"
probe "5 lisette identity (desktop, 7)" -H 'Bitwarden-Client-Name: desktop' -H 'Bitwarden-Client-Version: 2026.11.0' -H 'Device-Type: 7'
if [ -n "$browser_device" ]; then
  probe "6 web headers + browser's Device-Identifier" "${web[@]}" -H "Device-Identifier: $browser_device"
  probe "7 lisette identity + browser's Device-Identifier" -H 'Bitwarden-Client-Name: desktop' \
    -H 'Bitwarden-Client-Version: 2026.11.0' -H 'Device-Type: 7' -H "Device-Identifier: $browser_device"
fi
