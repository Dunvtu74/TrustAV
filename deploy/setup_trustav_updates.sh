#!/usr/bin/env bash
# Sets up a dedicated HTTPS endpoint for TrustAV rule updates on this server.
#
# Safety rules for this project:
#   * Never stops, reconfigures or deletes the existing "Траст-Деталь" service,
#     its Telegram components, or any unrelated nginx site.
#   * Refuses to continue if ports 80/443 are already occupied by a non-nginx
#     process (in that case stop and coordinate before changing anything).
#   * All changes are confined to: an nginx site named trustav-updates, its
#     static directory /var/www/trustav-updates and /var/www/html/.well-known.
#
# Usage (as root):
#   DOMAIN=updates.example.ru EMAIL=admin@example.ru bash setup_trustav_updates.sh
# EMAIL may be empty: certificate is then issued without a contact address.

set -euo pipefail

DOMAIN="${DOMAIN:-}"
EMAIL="${EMAIL:-}"
EXPECTED_IP="${EXPECTED_IP:-195.209.208.162}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SITE_NAME="trustav-updates"
WEBROOT="/var/www/trustav-updates"
ACME_ROOT="/var/www/trustav-updates-acme"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo)." >&2
  exit 1
fi
if [[ -z "$DOMAIN" || ! "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]]; then
  echo "DOMAIN is required, e.g. DOMAIN=updates.example.ru" >&2
  exit 1
fi

echo "== 1. Read-only environment audit =="
echo "-- Listening TCP sockets on 80/443:"
ss -lntp 2>/dev/null | awk 'NR==1 || /:80 |:443 /' || true

# Determine whether 80/443 are free or already served exclusively by nginx.
for port in 80 443; do
  holders="$(ss -lntpH "sport = :$port" 2>/dev/null | awk '{print $NF}' | sort -u || true)"
  if [[ -n "$holders" ]] && ! grep -qi 'nginx' <<<"$holders"; then
    echo "Port $port is occupied by non-nginx process(es): $holders" >&2
    echo "Refusing to touch existing services. Stop and coordinate." >&2
    exit 2
  fi
done

resolved="$(getent ahostsv4 "$DOMAIN" | awk '{print $1}' | sort -u | tr '\n' ' ')"
if [[ -z "$resolved" ]]; then
  echo "Domain $DOMAIN does not resolve yet. Create the A record first." >&2
  exit 3
fi
if ! grep -qw "$EXPECTED_IP" <<<"$resolved"; then
  echo "Warning: $DOMAIN resolves to [$resolved], expected $EXPECTED_IP. Continue only if this is intentional." >&2
  read -r -p "Continue? [y/N] " answer
  [[ "$answer" =~ ^[Yy]$ ]] || exit 3
fi

echo "== 2. Install nginx and certbot =="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nginx certbot

echo "== 3. Static directory and HTTP bootstrap for ACME =="
install -d -m 755 -o www-data -g www-data "$WEBROOT" "$WEBROOT/stable" "$WEBROOT/packs"
install -d -m 755 "$ACME_ROOT/.well-known/acme-challenge"
chown -R www-data:www-data "$ACME_ROOT"
chmod -R a+rX "$ACME_ROOT"

bootstrap="$(mktemp)"
sed -e "s|__DOMAIN__|$DOMAIN|g" -e "s|/var/www/html|$ACME_ROOT|g" "$SCRIPT_DIR/nginx-http-bootstrap.conf" > "$bootstrap"
install -m 644 "$bootstrap" "/etc/nginx/sites-available/$SITE_NAME.conf"
rm -f "$bootstrap"
ln -sfn "/etc/nginx/sites-available/$SITE_NAME.conf" "/etc/nginx/sites-enabled/$SITE_NAME.conf"
nginx -t
systemctl enable --now nginx
systemctl reload nginx

echo "== 4. Issue Let's Encrypt certificate (webroot) =="
certbot_args=(certonly --webroot -w "$ACME_ROOT" -d "$DOMAIN" --non-interactive --agree-tos --keep-until-expiring --deploy-hook "systemctl reload nginx")
if [[ -n "$EMAIL" ]]; then
  certbot_args+=(-m "$EMAIL")
else
  certbot_args+=(--register-unsafely-without-email)
fi
certbot "${certbot_args[@]}"

echo "== 5. Install final HTTPS site =="
final="$(mktemp)"
sed -e "s|__DOMAIN__|$DOMAIN|g" "$SCRIPT_DIR/nginx-trustav-updates.conf" > "$final"
install -m 644 "$final" "/etc/nginx/sites-available/$SITE_NAME.conf"
rm -f "$final"
nginx -t
systemctl reload nginx
systemctl enable --now certbot.timer >/dev/null 2>&1 || true

echo "== Done =="
echo "Endpoint base URL: https://$DOMAIN"
echo "Upload a signed pack with deploy_rules.py; the service will fetch:"
echo "  https://$DOMAIN/stable/trustav-rules.tavpack"
