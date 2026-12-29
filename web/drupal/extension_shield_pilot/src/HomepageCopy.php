<?php

namespace Drupal\extension_shield_pilot;

use Drupal\node\Entity\Node;

/**
 * Puts the approved homepage copy (homepage.json) into Drupal.
 */
final class HomepageCopy {

  /**
   * Creates the Homepage, or fills only its empty fields. Text that is
   * already there is never overwritten, so this is safe to repeat.
   */
  public static function apply(array $home, int $uid): string {
    if (($wording = RetiredScoreCopy::match($home)) !== NULL) {
      throw new \DomainException("Homepage: retired score wording \"$wording\". Fix homepage.json first.");
    }
    $storage = \Drupal::entityTypeManager()->getStorage('node');
    $existing = $storage->loadByProperties(['type' => 'homepage']);
    if (!$existing) {
      $node = Node::create(['type' => 'homepage', 'uid' => $uid, 'title' => $home['title'], 'moderation_state' => 'published']);
      EditorialModel::write($node, EditorialModel::HOME, $home);
      return self::save($node, $uid, 'Approved homepage copy.', 'Homepage: created and published.');
    }

    $node = reset($existing);
    $empty = array_filter(
      EditorialModel::HOME,
      static fn (array $field): bool => $node->get(EditorialModel::field($field[0]))->isEmpty(),
    );
    $copy = array_filter(array_intersect_key($home, $empty), static fn ($value): bool => $value !== []);
    if (!$copy) {
      return 'Homepage: complete, left alone.';
    }
    if ($node->get('moderation_state')->value !== 'published') {
      return 'Homepage: not published, left alone.';
    }
    if ((int) $storage->getLatestRevisionId($node->id()) !== (int) $node->getRevisionId()) {
      throw new \LogicException('The Homepage has an unpublished draft. Publish it or go back to the published copy, then run this again.');
    }
    EditorialModel::write($node, EditorialModel::HOME, $copy);
    $node->setNewRevision();
    return self::save($node, $uid, 'Approved copy for empty homepage fields.', 'Homepage: filled ' . implode(', ', array_keys($copy)) . '.');
  }

  private static function save(Node $node, int $uid, string $log, string $report): string {
    $node->setRevisionUserId($uid);
    $node->setRevisionLogMessage($log);
    $node->setRevisionCreationTime(\Drupal::time()->getRequestTime());
    $node->save();
    return $report;
  }

}
