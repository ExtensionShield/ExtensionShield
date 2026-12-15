<?php

/**
 * @file
 * Imports already-public copy into the local Drupal: Articles from
 * articles.json and Basic pages from pages.json, whichever are beside this
 * script, with the images they name in media/. Rules:
 * Drupal\extension_shield_pilot\ContentImporter.
 *
 * Write the inputs:
 *   node web/scripts/export-fixture.mjs --bundle <ddev project>/pilot/articles.json
 *   node web/scripts/extract-legacy.mjs --bundle <ddev project>/pilot/pages.json
 * Run:
 *   ddev drush php:script pilot/import.php
 * Overwrite entries edited in Drupal on purpose (slugs or paths):
 *   IMPORT_REPLACE_EDITED=honey,/open-source ddev drush php:script pilot/import.php
 */

use Drupal\extension_shield_pilot\ContentImporter;

$read = static fn (string $name): ?array => is_file(__DIR__ . "/$name")
  ? json_decode(file_get_contents(__DIR__ . "/$name"), TRUE, 64, JSON_THROW_ON_ERROR)
  : NULL;
$importer = new ContentImporter(array_filter(explode(',', getenv('IMPORT_REPLACE_EDITED') ?: '')), __DIR__ . '/media');
$report = [];
if ($articles = $read('articles.json')) {
  $report = array_merge($report, $importer->articles($articles['articles']));
}
if ($pages = $read('pages.json')) {
  $report = array_merge($report, $importer->pages($pages['pages']));
}
echo ($report ? implode("\n", $report) : 'Nothing to import: no articles.json or pages.json beside this script.') . "\n";
