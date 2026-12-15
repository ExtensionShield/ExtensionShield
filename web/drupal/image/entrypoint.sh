#!/bin/sh
# Prepares the files volume, listens on $PORT when the host sets one, and
# starts the publish worker beside Apache. Installing or updating the site is
# a separate, deliberate step (README, "Hosted Drupal").
set -eu

# On any host but this machine, Drupal must sit behind Cloudflare Access, so
# refuse to start without the settings that check its token (AccessGate).
for host in $(echo "${DRUPAL_TRUSTED_HOSTS:-}" | tr ',' ' '); do
  case "$host" in
    localhost|127.0.0.1) ;;
    *)
      if [ -z "${EXTENSION_SHIELD_ACCESS_TEAM:-}" ] || [ -z "${EXTENSION_SHIELD_ACCESS_AUD:-}" ]; then
        echo "entrypoint: $host needs EXTENSION_SHIELD_ACCESS_TEAM and EXTENSION_SHIELD_ACCESS_AUD" >&2
        exit 1
      fi
      ;;
  esac
done

mkdir -p /data/public /data/private
chown www-data:www-data /data/public /data/private
chmod 0750 /data/private

if [ -n "${PORT:-}" ] && [ "$PORT" != 80 ]; then
  sed -i "s/^Listen 80\$/Listen ${PORT}/" /etc/apache2/ports.conf
  sed -i "s/<VirtualHost \*:80>/<VirtualHost *:${PORT}>/" /etc/apache2/sites-enabled/000-default.conf
fi

if [ "${PUBLISH_WORKER:-1}" = 1 ]; then
  su -s /bin/sh www-data -c worker.sh &
fi

exec docker-php-entrypoint "$@"
