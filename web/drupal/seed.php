<?php

/**
 * @file
 * Creates the local editorial users and the Homepage entry. Articles and
 * Basic pages come from import.php.
 */

use Drupal\Core\Site\Settings;
use Drupal\extension_shield_pilot\EditorialModel;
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

$nodeStorage = \Drupal::entityTypeManager()->getStorage('node');
$home = json_decode(file_get_contents(__DIR__ . '/homepage.json'), TRUE, 64, JSON_THROW_ON_ERROR);
$homepages = $nodeStorage->loadByProperties(['type' => 'homepage']);
if ($homepages) {
  // Fill Homepage fields added after the entry was created. Fields that
  // already hold a value are never overwritten, so the seed is safe to repeat.
  $node = reset($homepages);
  $missing = array_filter(
    EditorialModel::HOME,
    static fn (array $definition): bool => $node->get(EditorialModel::field($definition[0]))->isEmpty(),
  );
  if ($missing && $node->moderation_state->value === 'published') {
    if ((int) $nodeStorage->getLatestRevisionId($node->id()) !== (int) $node->getRevisionId()) {
      throw new LogicException('The Homepage has an unpublished revision. Publish it or return it to the published copy, then repeat the seed.');
    }
    EditorialModel::write($node, $missing, array_intersect_key($home, $missing));
    $node->setNewRevision();
    $node->setRevisionUserId($accounts['writer']->id());
    $node->setRevisionLogMessage('Seed: add approved copy for new Homepage fields.');
    $node->save();
  }
}
else {
  $node = Node::create([
    'type' => 'homepage',
    'uid' => $accounts['writer']->id(),
    'title' => $home['title'],
    'moderation_state' => 'published',
  ]);
  EditorialModel::write($node, EditorialModel::HOME, $home);
  $node->save();
}
