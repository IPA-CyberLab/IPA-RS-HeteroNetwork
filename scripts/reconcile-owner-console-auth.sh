#!/usr/bin/env bash
set -euo pipefail

readonly bootstrap_env="${HETERONETWORK_PUBLIC_SERVICES_BOOTSTRAP_ENV:-/etc/heteronetwork/public-services/bootstrap.env}"
readonly autopilot="${HETERONETWORK_PUBLIC_SERVICES_AUTOPILOT:-/opt/heteronetwork/libexec/public-services-autopilot.sh}"
readonly owner_email="${HETERONETWORK_OWNER_EMAIL:-}"
readonly client_id="ipars-web"

fail() {
  printf 'reconcile-owner-console-auth: %s\n' "$*" >&2
  exit 1
}

[[ "$(id -u)" == 0 ]] || fail "must run as root"
[[ "$owner_email" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$ ]] \
  || fail "HETERONETWORK_OWNER_EMAIL must be set to the existing HeteroCloud owner email"
[[ -f "$bootstrap_env" && ! -L "$bootstrap_env" ]] \
  || fail "public-services bootstrap configuration is unavailable"
[[ -x "$autopilot" && ! -L "$autopilot" ]] \
  || fail "public-services autopilot is unavailable"
command -v base64 >/dev/null || fail "base64 is required"
command -v awk >/dev/null || fail "awk is required"
command -v systemctl >/dev/null || fail "systemctl is required"

bootstrap_uid="$(stat -c '%u' "$bootstrap_env")"
bootstrap_mode="$(stat -c '%a' "$bootstrap_env")"
[[ "$bootstrap_uid" == 0 && "$bootstrap_mode" == 600 ]] \
  || fail "public-services bootstrap configuration has unsafe ownership or mode"

encode() {
  printf '%s' "$1" | base64 | tr -d '\r\n'
}

decode_entry() {
  local key="$1" encoded
  encoded="$(awk -F= -v key="$key" '$1 == key {value = substr($0, index($0, "=") + 1)} END {print value}' "$bootstrap_env")"
  [[ -n "$encoded" ]] || return 0
  printf '%s' "$encoded" | base64 --decode
}

# A native release must not silently move an already-private owner console
# back to the public HeteroCloud realm.
current_issuer="$(decode_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_ISSUER_URL_B64 || true)"
if [[ "$current_issuer" =~ ^https?://[a-z0-9.-]+\.heteronetwork\.internal(:[0-9]+)?/realms/heteronetwork$ ]]; then
  current_client="$(decode_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_CLIENT_ID_B64 || true)"
  current_owner="$(decode_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_REQUIRED_EMAIL_B64 || true)"
  current_origin="$(decode_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_DEVICE_VERIFICATION_ORIGIN_B64 || true)"
  [[ "$current_client" == "$client_id" && "${current_owner,,}" == "${owner_email,,}" \
     && "$current_origin" == "${current_issuer%/realms/heteronetwork}" ]] \
    || fail "private owner configuration does not match the declared owner"
  printf 'reconcile-owner-console-auth: preserved VPN-only owner authentication\n'
  exit 0
fi

# Read site endpoints from the protected bootstrap configuration. An
# operator can provide overrides when moving an existing installation.
verification_origin="${HETERONETWORK_OWNER_OIDC_VERIFICATION_ORIGIN:-$(decode_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_DEVICE_VERIFICATION_ORIGIN_B64)}"
issuer="${HETERONETWORK_OWNER_OIDC_ISSUER_URL:-$current_issuer}"
auth_base="${HETERONETWORK_OWNER_OIDC_AUTH_BASE_URL:-$(decode_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_AUTH_BASE_URL_B64)}"
backchannel="${HETERONETWORK_OWNER_OIDC_BACKCHANNEL_BASE_URL:-$(decode_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_BACKCHANNEL_BASE_URL_B64)}"

[[ "$verification_origin" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] \
  || fail "HETERONETWORK_OWNER_OIDC_VERIFICATION_ORIGIN must be an HTTPS origin"
if [[ -n "${HETERONETWORK_OWNER_OIDC_VERIFICATION_ORIGIN:-}" && -z "${HETERONETWORK_OWNER_OIDC_ISSUER_URL:-}" ]]; then
  issuer="$verification_origin/id/realms/heterocloud"
fi
[[ "$issuer" =~ ^https://[^[:space:]]+$ ]] || fail "a site OIDC issuer is required"
[[ "$auth_base" =~ ^https?://[^[:space:]]+$ ]] || fail "a site OIDC authentication URL is required"
[[ "$backchannel" =~ ^https?://[^[:space:]]+$ ]] || fail "a site OIDC backchannel URL is required"

replace_entry() {
  local key="$1" value="$2" temporary
  temporary="$(mktemp "$(dirname "$bootstrap_env")/.bootstrap.env.XXXXXX")"
  awk -v key="$key" -v value="$value" '
    BEGIN { replaced = 0 }
    index($0, key "=") == 1 {
      if (!replaced) print key "=" value
      replaced = 1
      next
    }
    { print }
    END { if (!replaced) print key "=" value }
  ' "$bootstrap_env" >"$temporary"
  chown root:root "$temporary"
  chmod 0600 "$temporary"
  mv -f "$temporary" "$bootstrap_env"
}

fallbacks="$(decode_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_BACKCHANNEL_FALLBACK_BASE_URLS_B64 || true)"
fallbacks="${fallbacks//\/realms\/heteronetwork/\/realms\/heterocloud}"

replace_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_ISSUER_URL_B64 "$(encode "$issuer")"
replace_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_CLIENT_ID_B64 "$(encode "$client_id")"
replace_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_AUTH_BASE_URL_B64 "$(encode "$auth_base")"
replace_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_BACKCHANNEL_BASE_URL_B64 \
  "$(encode "$backchannel")"
replace_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_BACKCHANNEL_FALLBACK_BASE_URLS_B64 \
  "$(encode "$fallbacks")"
replace_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_SCOPES_B64 \
  "$(encode 'openid profile email')"
replace_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_DEVICE_VERIFICATION_ORIGIN_B64 \
  "$(encode "$verification_origin")"
replace_entry HETERONETWORK_PUBLIC_SERVICES_OIDC_REQUIRED_EMAIL_B64 \
  "$(encode "${owner_email,,}")"

if [[ "$(systemctl show heteronetwork-public-services-autopilot.service \
  --property=LoadState --value 2>/dev/null)" == "loaded" ]]; then
  systemctl restart heteronetwork-public-services-autopilot.service
else
  "$autopilot"
fi
printf '%s\n' 'reconcile-owner-console-auth: configured owner authentication'
