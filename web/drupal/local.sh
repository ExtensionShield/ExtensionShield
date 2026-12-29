#!/bin/sh
# Drupal on your own computer, from the same image as the hosted one.
#
#   npm run drupal            start it (the first time: install it and load the content)
#   npm run drupal -- login   print a one-time sign-in link
#   npm run drupal -- stop    stop it, and keep your edits
#   npm run drupal -- reset   delete it with your edits, to start again
#
# Random passwords go to web/.env.drupal, which git ignores. `npm run
# dev:drupal` starts the website with the same file.
set -eu
web=$(cd "$(dirname "$0")/.." && pwd)
env_file="$web/.env.drupal"
drupal=http://127.0.0.1:18446
site=http://127.0.0.1:3100

compose() { docker compose -p extensionshield-drupal -f "$web/drupal/image/compose.yml" --env-file "$env_file" "$@"; }
drush() { compose exec -T -u www-data drupal drush "$@"; }
secret() { openssl rand -hex 32; }

[ "${1:-start}" = website ] || docker info >/dev/null 2>&1 || { echo "Docker is not running. Start Docker Desktop or OrbStack, then try again." >&2; exit 1; }

if [ ! -f "$env_file" ]; then
  case "${1:-start}" in start) ;; *) echo "Drupal is not set up yet. Run: npm run drupal" >&2; exit 1 ;; esac
  reader=$(secret) publish=$(secret) preview=$(secret)
  (umask 077; cat > "$env_file" <<VALUES
# Made by drupal/local.sh for this computer only.
DRUPAL_DB_PASSWORD=$(secret)
DRUPAL_HASH_SALT=$(secret)
EXTENSION_SHIELD_READER_PASSWORD=$reader
EXTENSION_SHIELD_PUBLISH_SECRET=$publish
EXTENSION_SHIELD_PREVIEW_SECRET=$preview
# The website reads these.
CONTENT_SOURCE=drupal
DRUPAL_ORIGIN=$drupal
DRUPAL_READER_USER=pilot_reader
DRUPAL_READER_PASSWORD=$reader
DRUPAL_PUBLISH_SECRET=$publish
DRUPAL_PREVIEW_SECRET=$preview
VALUES
  )
fi

login() { drush user:login --uri="$drupal" --no-browser; }

case "${1:-start}" in
  start)
    compose up -d --build --wait
    if ! drush status --field=bootstrap 2>/dev/null | grep -q Successful; then
      drush site:install minimal --site-name='ExtensionShield Editorial' --account-name=admin --account-pass="$(secret)" -y
      drush en extension_shield_pilot -y
    fi
    drush updatedb -y
    drush php:script pilot/bootstrap.php
    drush cache:rebuild
    printf '\nDrupal is ready. Sign in once with this link:\n'
    login
    printf '\nNow start the website, then open %s\n  npm run dev:drupal\n' "$site"
    ;;
  login) login ;;
  # npm run dev:drupal. These settings win over .env.local.
  website) cd "$web"; set -a; . "$env_file"; set +a; exec node node_modules/next/dist/bin/next dev -p 3100 ;;
  stop) compose stop ;;
  reset) compose down -v; rm -f "$env_file" ;;
  *) echo "Use: npm run drupal [-- login | stop | reset]" >&2; exit 1 ;;
esac
