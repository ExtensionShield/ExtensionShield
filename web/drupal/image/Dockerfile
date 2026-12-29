# syntax=docker/dockerfile:1
#
# The editorial Drupal: Drupal 11 with Paragraphs, Drush, the
# extension_shield_pilot module and the extensionshield_studio theme.
# Every setting and secret comes from environment variables (settings.php).
#
# Build from the repository root:
#   docker build -f web/drupal/image/Dockerfile -t extensionshield-drupal .

# The published copy that bootstrap.php imports on a fresh site.
FROM node:22-bookworm-slim AS bundle
WORKDIR /src/web
COPY web/content ./content
COPY web/public ./public
COPY web/scripts/export-fixture.mjs web/scripts/bundle-pages.mjs web/scripts/content-repo.mjs ./scripts/
COPY web/src/content/fixtures ./src/content/fixtures
RUN mkdir -p /out \
 && node scripts/export-fixture.mjs --bundle /out/articles.json \
 && node scripts/bundle-pages.mjs --bundle /out/pages.json \
 && cp src/content/fixtures/homepage.json /out/

FROM drupal:11.5.0-php8.4-apache-bookworm
WORKDIR /opt/drupal

# The MariaDB client, for drush sql:dump backups and sql:cli. Production PHP
# settings, without the version header.
RUN apt-get update \
 && apt-get install -y --no-install-recommends mariadb-client \
 && rm -rf /var/lib/apt/lists/* \
 && cp "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini" \
 && printf 'expose_php = Off\nmemory_limit = 256M\nupload_max_filesize = 16M\npost_max_size = 16M\n' > "$PHP_INI_DIR/conf.d/zz-extensionshield.ini"

COPY web/drupal/image/composer.json web/drupal/image/composer.lock ./
RUN composer install --no-dev --no-interaction --no-progress --optimize-autoloader \
 && composer clear-cache
ENV PATH="/opt/drupal/vendor/bin:${PATH}"

COPY web/drupal/extension_shield_pilot web/modules/custom/extension_shield_pilot
COPY web/drupal/extensionshield_studio web/themes/custom/extensionshield_studio
COPY web/drupal/image/settings.php web/sites/default/settings.php
COPY web/drupal/bootstrap.php web/drupal/homepage.php pilot/
COPY --from=bundle /out/ pilot/
COPY web/drupal/image/apache.conf /etc/apache2/conf-enabled/zz-extensionshield.conf
COPY web/drupal/image/entrypoint.sh web/drupal/image/worker.sh /usr/local/bin/

# Uploaded files live on one volume mounted at /data (the host attaches it;
# Railway refuses a VOLUME line): public files (style
# derivatives) and private files (header images, served only through the
# module's read API).
# Code and settings belong to root; www-data writes only the volume and the
# config export folder.
RUN mkdir -p config/sync && chown www-data:www-data config/sync \
 && rm -rf web/sites/default/files \
 && chown -R root:root web/modules web/themes web/sites \
 && ln -s /data/public web/sites/default/files \
 && chmod 0444 web/sites/default/settings.php \
 && chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/worker.sh

ENTRYPOINT ["entrypoint.sh"]
CMD ["apache2-foreground"]
