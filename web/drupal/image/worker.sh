#!/bin/sh
# Delivers publish events to the website: the queue every 20 seconds, cron
# every five minutes as the backup. Quiet until the site is installed.
cd /opt/drupal
i=0
while true; do
  if drush status --field=bootstrap 2>/dev/null | grep -q Successful; then
    drush queue:run extension_shield_pilot_publish --time-limit=15 -q || echo "worker: publish queue run failed" >&2
    if [ $((i % 15)) -eq 0 ]; then
      drush cron -q || echo "worker: cron failed" >&2
    fi
    i=$((i + 1))
  fi
  sleep 20
done
