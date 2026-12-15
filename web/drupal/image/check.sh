#!/bin/sh
# Builds the Drupal image, installs a fresh site in it with MariaDB, runs the
# hosted bootstrap and checks the read API. Random secrets, thrown away after.
# Run from anywhere: web/drupal/image/check.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
env_file=$(mktemp)
trap 'docker compose -p es-drupal-check -f "$here/compose.yml" --env-file "$env_file" down -v >/dev/null 2>&1; rm -f "$env_file"' EXIT
for name in DRUPAL_DB_PASSWORD DRUPAL_HASH_SALT EXTENSION_SHIELD_READER_PASSWORD EXTENSION_SHIELD_PUBLISH_SECRET EXTENSION_SHIELD_PREVIEW_SECRET; do
  echo "$name=$(openssl rand -hex 32)" >> "$env_file"
done
echo "EXTENSION_SHIELD_PUBLISH_URL=http://127.0.0.1:9/unused" >> "$env_file"
compose() { docker compose -p es-drupal-check -f "$here/compose.yml" --env-file "$env_file" "$@"; }
drush() { compose exec -T -u www-data drupal drush "$@"; }

compose up -d --build --wait
compose exec -T drupal composer audit --locked --no-interaction
drush site:install minimal --site-name='ExtensionShield Editorial' --account-name=admin --account-pass="$(openssl rand -hex 24)" -y
drush en extension_shield_pilot -y
drush updatedb -y
drush php:script pilot/bootstrap.php

fail=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1 (got $2, want $3)"; fail=1; fi; }
base=http://127.0.0.1:18446
reader_password=$(grep '^EXTENSION_SHIELD_READER_PASSWORD=' "$env_file" | cut -d= -f2)
check "read API refuses anonymous reads" "$(curl -s -o /dev/null -w '%{http_code}' "$base/extension-shield-pilot/pages")" 401
check "read API answers the reader" "$(curl -s -o /dev/null -w '%{http_code}' -u "pilot_reader:$reader_password" "$base/extension-shield-pilot/pages")" 200
want=$(ls "$here/../../src/content/fixtures/pages" | wc -l | tr -d ' ')
got=$(curl -s -u "pilot_reader:$reader_password" "$base/extension-shield-pilot/pages" | grep -o '"path"' | wc -l | tr -d ' ')
check "every Basic page fixture is published" "$got" "$want"
check "homepage is published" "$(curl -s -o /dev/null -w '%{http_code}' -u "pilot_reader:$reader_password" "$base/extension-shield-pilot/homepage")" 200
check "settings.php is not served" "$(curl -s -o /dev/null -w '%{http_code}' "$base/sites/default/settings.php")" 403
check "no PHP version header" "$(curl -sI "$base/user/login" | grep -ci '^x-powered-by' || true)" 0
check "publish worker is running" "$(compose exec -T drupal sh -c 'pgrep -f worker.sh >/dev/null && echo yes || echo no')" yes
check "private files are not world-readable" "$(compose exec -T drupal stat -c '%a %U' /data/private)" "750 www-data"
for path in core/install.php update.php core/rebuild.php core/authorize.php core/CHANGELOG.txt core/scripts/drupal; do
  check "/$path is not served" "$(curl -s -o /dev/null -w '%{http_code}' "$base/$path")" 403
done
check "code is not writable by the web server" "$(compose exec -T -u www-data drupal sh -c 'test -w web/modules/custom || test -w web/sites/default && echo writable || echo read-only')" read-only

# Cloudflare Access: the token check itself, then the site with the gate on.
compose cp "$here/../check-access-token.php" drupal:/tmp/check-access-token.php
check "Access token check" "$(drush php:script /tmp/check-access-token.php 2>&1 | tail -1)" "All Access token checks passed"
printf 'EXTENSION_SHIELD_ACCESS_TEAM=es-check.cloudflareaccess.com\nEXTENSION_SHIELD_ACCESS_AUD=aud-check\n' >> "$env_file"
compose up -d --wait drupal
check "gate refuses a request without a token" "$(curl -s -o /dev/null -w '%{http_code}' "$base/user/login")" 403
check "gate refuses a forged token" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Cf-Access-Jwt-Assertion: a.b.c' "$base/user/login")" 403
check "gate refuses the reader without a token" "$(curl -s -o /dev/null -w '%{http_code}' -u "pilot_reader:$reader_password" "$base/extension-shield-pilot/pages")" 403
check "drush still works with the gate on" "$(drush status --field=bootstrap 2>/dev/null)" Successful
check "a public host without Access settings does not start" "$(compose run --rm --no-deps -e DRUPAL_TRUSTED_HOSTS=editor.example.com -e EXTENSION_SHIELD_ACCESS_TEAM= -e EXTENSION_SHIELD_ACCESS_AUD= drupal true >/dev/null 2>&1 && echo started || echo refused)" refused
exit $fail
