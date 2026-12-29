<?php

/**
 * @file
 * Updates for sites installed from an earlier version of this module.
 *
 * Earlier steps (editorial_fields, homepage_sections, hero_loop, articles,
 * pages, studio) were folded into EditorialSchema::install(), which only adds
 * what is missing. They are listed in removed_post_updates.
 */

use Drupal\Core\Entity\Entity\EntityFormDisplay;
use Drupal\extension_shield_pilot\EditorialModel;
use Drupal\extension_shield_pilot\EditorialSchema;
use Drupal\extension_shield_pilot\StudioSetup;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\paragraphs\Entity\ParagraphsType;
use Drupal\taxonomy\Entity\Vocabulary;

/**
 * Implements hook_removed_post_updates().
 */
function extension_shield_pilot_removed_post_updates(): array {
  $folded = '1.x (folded into EditorialSchema::install)';
  return array_fill_keys(array_map(
    static fn (string $name): string => "extension_shield_pilot_post_update_$name",
    ['editorial_fields', 'homepage_sections', 'hero_loop', 'articles', 'pages', 'studio'],
  ), $folded);
}

/**
 * Converts any Article still stored as JSON, then removes the JSON textarea
 * and the unused Topics field and vocabulary.
 */
function extension_shield_pilot_post_update_retire_legacy_fields(): string {
  EditorialSchema::install();
  StudioSetup::install();

  $nodes = \Drupal::entityTypeManager()->getStorage('node');

  // Articles saved before collections existed are guides. Record that on
  // every revision, in place, so the collection is never empty.
  $collection = EditorialModel::field('collection');
  $missing = $nodes->getQuery()->accessCheck(FALSE)->allRevisions()
    ->condition('type', 'guide')->notExists($collection)->execute();
  foreach (array_keys($missing) as $vid) {
    $revision = $nodes->loadRevision($vid);
    $revision->set($collection, 'guide');
    $revision->setNewRevision(FALSE);
    $revision->setSyncing(TRUE);
    $revision->save();
  }

  $converted = [];
  if (FieldStorageConfig::loadByName('node', 'field_pilot_details')) {
    $ids = $nodes->getQuery()->accessCheck(FALSE)->allRevisions()
      ->condition('type', 'guide')->exists('field_pilot_details')->execute();
    foreach (array_unique(array_values($ids)) as $nid) {
      $latest = $nodes->loadRevision($nodes->getLatestRevisionId($nid));
      if ($latest->get('field_pilot_sections')->isEmpty() && !$latest->get('field_pilot_details')->isEmpty()) {
        $data = json_decode($latest->get('field_pilot_details')->value, TRUE, 64, JSON_THROW_ON_ERROR);
        EditorialModel::write($latest, EditorialModel::GUIDE, $data);
        $latest->set('field_pilot_details', NULL);
        $latest->setNewRevision();
        $latest->setRevisionLogMessage('Convert the JSON content to structured fields.');
        $latest->setSyncing(TRUE);
        $latest->save();
        $converted[] = $nid;
      }
    }
  }

  // The import's content hash included the topics. Re-stamp entries that
  // still hold exactly what the import wrote, so they are not later reported
  // as edited in Drupal. This changes no content and adds no revision.
  $restamped = 0;
  if (FieldStorageConfig::loadByName('node', 'field_pilot_topics')) {
    $imported = $nodes->getQuery()->accessCheck(FALSE)->condition('type', 'guide')
      ->exists(EditorialModel::field('import_hash'))->execute();
    foreach ($imported as $nid) {
      $latest = $nodes->loadRevision($nodes->getLatestRevisionId($nid));
      $current = EditorialModel::editorial($latest);
      $topics = array_map(static fn ($term): string => $term->get('field_pilot_key')->value, $latest->get('field_pilot_topics')->referencedEntities());
      $old = array_slice($current, 0, 4, TRUE) + ['topics' => $topics] + array_slice($current, 4, NULL, TRUE);
      $oldHash = hash('sha256', json_encode($old, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
      if ($oldHash === $latest->get(EditorialModel::field('import_hash'))->value) {
        $latest->set(EditorialModel::field('import_hash'), EditorialModel::editorialHash($latest));
        $latest->setNewRevision(FALSE);
        $latest->setSyncing(TRUE);
        $latest->save();
        $restamped++;
      }
    }
  }

  $removed = [];
  foreach (['field_pilot_details', 'field_pilot_topics'] as $name) {
    if ($field = FieldConfig::loadByName('node', 'guide', $name)) {
      EntityFormDisplay::load('node.guide.default')?->removeComponent($name)->save();
      $field->delete();
      $removed[] = $name;
    }
  }
  if ($vocabulary = Vocabulary::load('guide_topics')) {
    $vocabulary->delete();
    $removed[] = 'guide_topics vocabulary';
  }
  field_purge_batch(500);

  return sprintf('Set the collection on %d revision(s); converted %d JSON Article(s); re-stamped %d imported Article(s); removed %s.', count($missing), count($converted), $restamped, $removed ? implode(', ', $removed) : 'nothing');
}

/**
 * Adds the Homepage sections and FAQ, reusing the Section and FAQ blocks.
 */
function extension_shield_pilot_post_update_homepage_bands(): void {
  EditorialSchema::install();
}

/**
 * Adds formatted text (links in text) and the Basic page header image.
 */
function extension_shield_pilot_post_update_rich_text_and_images(): string {
  if (!\Drupal::service('stream_wrapper_manager')->isValidScheme('private')) {
    throw new \RuntimeException('Set $settings[\'file_private_path\'] outside the web root first: header images are private files.');
  }
  \Drupal::service('module_installer')->install(['text', 'filter', 'editor', 'ckeditor5', 'file', 'image']);
  EditorialSchema::install();
  return 'Added the Formatted text format and block, and the Basic page header image.';
}

/**
 * Adds the search title, for pages whose browser-tab title differs from the headline.
 */
function extension_shield_pilot_post_update_search_title(): void {
  EditorialSchema::install();
}

/**
 * Removes obsolete grants from the managed editorial roles.
 */
function extension_shield_pilot_post_update_reconcile_editorial_roles(): void {
  EditorialSchema::reconcileRoles();
}

/**
 * Removes the Homepage fields the finished homepage no longer shows (the old
 * intro, scan field, looping illustration, example and "What we check" copy,
 * and the homepage sections), and the two block types only they used.
 *
 * Editors no longer have to fill them in. Their stored values, on every
 * revision, are deleted with the fields: take a database backup first.
 */
function extension_shield_pilot_post_update_retire_homepage_fields(): string {
  $form = EntityFormDisplay::load('node.homepage.default');
  $removed = [];
  foreach (EditorialModel::RETIRED_HOME as $suffix) {
    $name = EditorialModel::field($suffix);
    if ($field = FieldConfig::loadByName('node', 'homepage', $name)) {
      $form?->removeComponent($name);
      $field->delete();
      $removed[] = $name;
    }
  }
  $form?->save();

  // The example evidence and "What we check" items were blocks of those
  // fields only. Delete them, then their block types.
  $paragraphs = \Drupal::entityTypeManager()->getStorage('paragraph');
  foreach (['pilot_check', 'pilot_evidence'] as $type) {
    if ($bundle = ParagraphsType::load($type)) {
      $ids = $paragraphs->getQuery()->accessCheck(FALSE)->condition('type', $type)->execute();
      foreach (array_chunk($ids, 50) as $chunk) {
        $paragraphs->delete($paragraphs->loadMultiple($chunk));
      }
      $bundle->delete();
      $removed[] = "$type block type";
    }
  }
  field_purge_batch(500);

  return 'Removed ' . ($removed ? implode(', ', $removed) : 'nothing') . '.';
}

/**
 * Adds the fields for the homepage's text and store reviews.
 *
 * Then run pilot/homepage.php once: it fills them with the approved copy.
 */
function extension_shield_pilot_post_update_homepage_text(): string {
  EditorialSchema::install();
  return 'Added the homepage text fields. Fill them with: drush php:script pilot/homepage.php';
}
