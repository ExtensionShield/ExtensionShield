# Working with Drupal

Drupal is where editors write the website's text. It's private: visitors never reach it, and it has no public pages of its own. The website reads what's published through a small read-only API.

New here? Do the [two-command setup](../README.md#set-up-drupal) first.

## What editors can fill in

| Content type | Used for | Name in the code |
| --- | --- | --- |
| Article | Guides, research and case studies | `guide` |
| Basic page | About, Contribute, Privacy Policy and the other [fixed pages](../drupal/extension_shield_pilot/basic-page-paths.json) | `pilot_page` |
| Homepage | The headline, each section's label, heading and text, the store rating and reviews, the questions, the links, and the search title | `homepage` |

Pages are built from blocks: text, formatted text, subheading, list, table, code, callout, statistics, steps and cards. Links that could run code are refused, once when an editor saves and again on the website.

The fields are defined once, in `EditorialModel.php`. An article's address and a page's path can't change after the first save.

**To add a new Basic page**, its path must be in `basic-page-paths.json`, and it needs a route in `app/`. Update Drupal first, then create and publish the page, then put the website live.

## Who does what

| Role | Can do |
| --- | --- |
| Writer | Write drafts and send them for review |
| Reviewer | Approve a draft or send it back |
| Publisher | Publish or withdraw a page |

- **Sign in** at `/user/login`. Only an administrator can create accounts.
- **Preview on website** shows a draft in the site's own design. The link works for ten minutes and isn't listed in search engines.
- **View** opens the live page.

## What happens after Publish

Drupal tells the website which page changed. The website reads the new version and shows it. If the website doesn't answer, Drupal tries up to 10 times, waiting longer each time.

If a page still looks old, send all of them again:

```bash
drush extension-shield:revalidate-all
drush queue:run extension_shield_pilot_publish
```

## The local Drupal

`npm run drupal` builds the same image as the hosted Drupal, with its own database, and loads the text saved in this repository.

- Drupal runs at `http://127.0.0.1:18446` and the website at `http://127.0.0.1:3100`.
- Random passwords are saved in `web/.env.drupal`. Git ignores this file, so never share or commit it.
- After you change the module or the theme, run `npm run drupal` again. Your edits stay.
- To run a Drupal command, use `docker exec -u www-data extensionshield-drupal-drupal-1 drush <command>`.

| Problem | Try |
| --- | --- |
| "Docker is not running" | Start Docker Desktop or OrbStack |
| "Port is already allocated" | Stop the other program that uses port 18446 |
| The website says it can't read the content | Check that `npm run drupal` finished, then restart `npm run dev:drupal` |
| Something is stuck | `npm run drupal -- reset`, then `npm run drupal`. This deletes your local edits |

## Changing the saved text

The text in `src/content/fixtures/` and `content/articles/` is loaded into a new Drupal. On a Drupal that already has content, it goes through the same draft, review and publish steps, and entries that were edited in Drupal are left alone.

After changing an article in `content/articles/`, run `npm run fixture:export`.

## Before you open a pull request

If you changed `drupal/`, run the same check as GitHub. It builds a separate Drupal, tests it and deletes it. Stop your local one first, because they use the same port.

```bash
npm run drupal -- stop
drupal/image/check.sh
```

<details>
<summary><b>Using DDEV instead</b></summary>

<br />

You need [DDEV](https://ddev.com) for the module's extra tests, because they use test accounts for each role. Run this in a new, empty folder:

```bash
web_dir=<path to this repository>/web

ddev config --project-name=extensionshield-drupal-local --project-type=drupal11 --docroot=web --php-version=8.4 --host-webserver-port=18445 --performance-mode=none
cp "$web_dir"/drupal/image/composer.json "$web_dir"/drupal/image/composer.lock .
ddev start
ddev composer install

# The module, the theme and the scripts
mkdir -p web/modules/custom web/themes/custom pilot private
rsync -a --delete "$web_dir/drupal/extension_shield_pilot" web/modules/custom/
rsync -a --delete "$web_dir/drupal/extensionshield_studio" web/themes/custom/
cp "$web_dir"/drupal/*.php "$web_dir/src/content/fixtures/homepage.json" pilot/

# The settings, with new random passwords
cat > .ddev/settings.pilot.php <<PHP
<?php
\$settings['extension_shield_pilot_reader_password'] = '$(openssl rand -hex 32)';
\$settings['extension_shield_pilot_publish_secret'] = '$(openssl rand -hex 32)';
\$settings['extension_shield_pilot_preview_secret'] = '$(openssl rand -hex 32)';
\$settings['extension_shield_pilot_publish_url'] = 'http://host.docker.internal:3100/api/drupal/publish';
\$settings['extension_shield_pilot_site_url'] = 'http://127.0.0.1:3100';
\$settings['file_private_path'] = '/var/www/html/private';
PHP
chmod u+w web/sites/default web/sites/default/settings.php
echo "require dirname(__DIR__, 3) . '/.ddev/settings.pilot.php';" >> web/sites/default/settings.php

# Install, add the test accounts and load the text
ddev drush site:install minimal --site-name='ExtensionShield Editorial' --account-name=admin --account-pass="$(openssl rand -hex 24)" -y
ddev drush en extension_shield_pilot -y
ddev drush php:script pilot/seed.php
node "$web_dir/scripts/export-fixture.mjs" --bundle pilot/articles.json
node "$web_dir/scripts/bundle-pages.mjs" --bundle pilot/pages.json
ddev drush php:script pilot/import.php
```

Then run the tests:

```bash
ddev drush php:script pilot/check-editorial.php        # editing rules and roles
ddev drush queue:delete extension_shield_pilot_publish
ddev drush php:script pilot/check-publish-queue.php    # telling the website about changes
```

To use this Drupal with the website, set `CONTENT_SOURCE=drupal`, `DRUPAL_ORIGIN=http://127.0.0.1:18445` and the same three passwords in `web/.env.local`, then run `npm run dev -- -p 3100`. A third test, `check-public-withdrawal.php`, needs that website running.

</details>

## The hosted Drupal

For maintainers. It's the image in `drupal/image/`, with MariaDB and one volume at `/data` for uploaded files. Build it from the repository root:

```bash
docker build -f web/drupal/image/Dockerfile -t extensionshield-drupal .
```

**After a new image:**

```bash
drush updatedb -y && drush cache:rebuild
```

If the update added homepage fields, fill the empty ones with the saved text. It changes no other page and overwrites nothing:

```bash
drush php:script pilot/homepage.php
```

**On a new, empty site**, as `www-data` in `/opt/drupal`:

```bash
drush site:install minimal --site-name='ExtensionShield Editorial' --account-name=<admin> --account-pass=<random> -y
drush en extension_shield_pilot -y
drush updatedb -y
drush php:script pilot/bootstrap.php
drush extension-shield:revalidate-all
```

**Settings** come only from the environment (`drupal/image/settings.php`):

| Setting | What it is |
| --- | --- |
| `DRUPAL_DB_HOST`, `DRUPAL_DB_PORT`, `DRUPAL_DB_NAME`, `DRUPAL_DB_USER`, `DRUPAL_DB_PASSWORD` | The database |
| `DRUPAL_HASH_SALT` | 32 or more random characters |
| `DRUPAL_TRUSTED_HOSTS` | The host names it answers to, separated by commas |
| `EXTENSION_SHIELD_READER_PASSWORD` | The website's read-only account |
| `EXTENSION_SHIELD_PUBLISH_URL`, `EXTENSION_SHIELD_PUBLISH_SECRET` | Where to report a published page, and the shared secret |
| `EXTENSION_SHIELD_SITE_URL` | The website's address, for View links |
| `EXTENSION_SHIELD_PREVIEW_URL`, `EXTENSION_SHIELD_PREVIEW_SECRET` | The preview address, and the shared secret |
| `EXTENSION_SHIELD_ACCESS_TEAM`, `EXTENSION_SHIELD_ACCESS_AUD` | Cloudflare Access. Outside your own computer, Drupal won't start without them |
| `PORT` | The port it listens on (80 if not set) |
| `PUBLISH_WORKER` | `0` turns off the built-in publish worker |

- **Publish worker:** starts with the container. It runs `drush queue:run extension_shield_pilot_publish` every 20 seconds, and `drush cron` every five minutes as the backup.
- **Access:** every request must carry a valid Cloudflare Access token. Don't give the service a public address of its own.
