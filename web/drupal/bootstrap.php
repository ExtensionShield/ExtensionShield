<?php

/**
 * @file
 * Prepares a hosted Drupal (staging, then production) for the website. Unlike
 * seed.php it creates no shared test logins:
 *
 * - The website's reader account, pilot_reader, with the password from
 *   settings (extension_shield_pilot_reader_password). Run again after
 *   rotating it.
 * - One identified import account, content_import, with the Writer, Reviewer
 *   and Publisher roles and no password or email, so nobody can sign in as
 *   it. Imports are recorded under its name.
 * - The Homepage, from homepage.json beside this script, only if there is
 *   none. An existing Homepage is never overwritten.
 * - The approved Articles and Basic pages, from articles.json and pages.json
 *   beside this script, through the same approval steps an editor's change
 *   takes (ContentImporter).
 *
 * Refuses to run while the local test accounts (pilot_writer and the others)
 * exist. Editors get their own accounts from an administrator.
 *
 * Order, on a fresh site:
 *   drush site:install minimal, enable extension_shield_pilot
 *   drush updatedb
 *   drush php:script bootstrap.php
 *   drush extension-shield:revalidate-all, then deliver the queue (drush cron)
 */

use Drupal\Core\Site\Settings;
use Drupal\extension_shield_pilot\ContentImporter;
use Drupal\extension_shield_pilot\EditorialModel;
use Drupal\extension_shield_pilot\RetiredScoreCopy;
use Drupal\node\Entity\Node;
use Drupal\user\Entity\User;

const IMPORT_ACCOUNT = 'content_import';

foreach (['pilot_writer', 'pilot_reviewer', 'pilot_publisher'] as $name) {
  if (user_load_by_name($name)) {
    throw new LogicException("$name is a local test account. Delete it before preparing a hosted site.");
  }
}

$readerPassword = Settings::get('extension_shield_pilot_reader_password');
if (!is_string($readerPassword) || strlen($readerPassword) < 32) {
  throw new LogicException('Set extension_shield_pilot_reader_password (at least 32 characters) in settings.php.');
}
$reader = user_load_by_name('pilot_reader') ?: User::create(['name' => 'pilot_reader', 'status' => 1]);
$reader->setPassword($readerPassword);
$reader->set('roles', ['pilot_reader']);
$reader->activate()->save();

$import = user_load_by_name(IMPORT_ACCOUNT) ?: User::create(['name' => IMPORT_ACCOUNT, 'pass' => NULL, 'mail' => NULL, 'status' => 1]);
$import->set('roles', ['pilot_writer', 'pilot_reviewer', 'pilot_publisher']);
$import->save();

$report = ['pilot_reader: ready.', IMPORT_ACCOUNT . ': ready.'];
$read = static fn (string $name): ?array => is_file(__DIR__ . "/$name")
  ? json_decode(file_get_contents(__DIR__ . "/$name"), TRUE, 64, JSON_THROW_ON_ERROR)
  : NULL;

$nodes = \Drupal::entityTypeManager()->getStorage('node');
if ($nodes->getQuery()->accessCheck(FALSE)->condition('type', 'homepage')->count()->execute()) {
  $report[] = 'Homepage: already there, left alone.';
}
else {
  $home = $read('homepage.json') ?? throw new LogicException('Put the approved homepage.json beside this script.');
  if (($wording = RetiredScoreCopy::match($home)) !== NULL) {
    throw new DomainException("Homepage: retired score wording \"$wording\". Fix homepage.json first.");
  }
  // Created published, as seed.php does: this is the approved copy.
  $node = Node::create(['type' => 'homepage', 'uid' => $import->id(), 'title' => $home['title'], 'moderation_state' => 'published']);
  EditorialModel::write($node, EditorialModel::HOME, $home);
  $node->setRevisionUserId($import->id());
  $node->setRevisionLogMessage('Bootstrap: approved homepage copy.');
  $node->save();
  $report[] = 'Homepage: created and published.';
}

$importer = new ContentImporter([], __DIR__ . '/media', IMPORT_ACCOUNT);
if ($articles = $read('articles.json')) {
  $report = array_merge($report, $importer->articles($articles['articles']));
}
if ($pages = $read('pages.json')) {
  $report = array_merge($report, $importer->pages($pages['pages']));
}
echo implode("\n", $report) . "\n";
