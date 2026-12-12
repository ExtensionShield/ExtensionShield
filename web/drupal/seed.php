<?php

/**
 * @file
 * Creates local editorial users and imports the already-public Guide fixture.
 */

use Drupal\Core\Site\Settings;
use Drupal\node\Entity\Node;
use Drupal\user\Entity\User;

$readerPassword = Settings::get('extension_shield_pilot_reader_password');
if (!$readerPassword) {
  throw new LogicException('Set extension_shield_pilot_reader_password in local Drupal settings.');
}

$accounts = [];
foreach (['writer', 'reviewer', 'publisher', 'reader'] as $role) {
  $name = "pilot_$role";
  $accounts[$role] = user_load_by_name($name);
  if (!$accounts[$role]) {
    $accounts[$role] = User::create([
      'name' => $name,
      'pass' => $role === 'reader' ? $readerPassword : bin2hex(random_bytes(24)),
      'status' => 1,
      'roles' => [$name],
    ]);
    $accounts[$role]->save();
  }
}

$fixture = json_decode(file_get_contents(__DIR__ . '/guide.json'), TRUE, 64, JSON_THROW_ON_ERROR);
$nodeStorage = \Drupal::entityTypeManager()->getStorage('node');
if ($nodeStorage->loadByProperties(['type' => 'guide', 'field_pilot_slug' => $fixture['slug']])) {
  return;
}

$termStorage = \Drupal::entityTypeManager()->getStorage('taxonomy_term');
$topics = [];
foreach ($fixture['topics'] as $key) {
  $matches = $termStorage->loadByProperties(['vid' => 'guide_topics', 'field_pilot_key' => $key]);
  if (count($matches) !== 1) {
    throw new LogicException("Expected one pilot topic with slug '$key'.");
  }
  $topics[] = reset($matches)->id();
}
$detailKeys = [
  'datePublished', 'dateModified', 'readingTimeMinutes', 'author',
  'keyFindings', 'sections', 'sources', 'faq', 'internalLinks',
];

// The fixture is already public. Normal editorial changes use the workflow.
Node::create([
  'type' => 'guide',
  'uid' => $accounts['writer']->id(),
  'title' => $fixture['title'],
  'created' => strtotime($fixture['datePublished'] . 'T00:00:00Z'),
  'field_pilot_slug' => $fixture['slug'],
  'field_pilot_summary' => $fixture['description'],
  'field_pilot_topics' => $topics,
  'field_pilot_details' => json_encode(array_intersect_key($fixture, array_flip($detailKeys)), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
  'moderation_state' => 'published',
])->save();
