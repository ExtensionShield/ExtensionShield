#!/bin/sh
# Prepares the files volume, listens on $PORT when the host sets one, and
# starts the publish worker beside Apache. Installing or updating the site is
# a separate, deliberate step (README, "Hosted Drupal").
set -eu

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
