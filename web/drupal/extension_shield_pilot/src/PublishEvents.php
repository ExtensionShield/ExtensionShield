<?php

namespace Drupal\extension_shield_pilot;

use Drupal\node\NodeInterface;

/**
 * Publish and withdraw events for Next.js, and the queue that delivers them.
 *
 * An event names what changed, never its content: Next.js reads the current
 * revision itself, so a repeated or late event can't restore old copy.
 */
final class PublishEvents {

  public const QUEUE = 'extension_shield_pilot_publish';

  /** Attempts per event before it is given up and logged. */
  public const MAX_ATTEMPTS = 10;

  private const BUNDLES = ['guide', 'homepage', 'pilot_page'];

  /**
   * The event for a node's default revision, or NULL when it has none.
   *
   * Only published and withdrawn content changes what the website shows.
   */
  public static function forNode(NodeInterface $node): ?array {
    if (!in_array($node->bundle(), self::BUNDLES, TRUE)) {
      return NULL;
    }
    $state = $node->moderation_state->value;
    if ($state !== 'published' && $state !== 'withdrawn') {
      return NULL;
    }
    $event = match ($node->bundle()) {
      'guide' => ['collection' => EditorialModel::collection($node), 'slug' => $node->get('field_pilot_slug')->value],
      'pilot_page' => ['collection' => 'page', 'path' => $node->get(EditorialModel::field('page_path'))->value],
      default => ['collection' => 'homepage'],
    };
    return ['action' => $state === 'published' ? 'publish' : 'withdraw'] + $event;
  }

  /**
   * Queues an event. $notBefore holds a retry back until that Unix time.
   */
  public static function enqueue(array $event, int $attempt = 0, int $notBefore = 0): void {
    \Drupal::queue(self::QUEUE)->createItem(['event' => $event, 'attempt' => $attempt, 'not_before' => $notBefore]);
  }

  /**
   * Queues one event for every published or withdrawn entry.
   *
   * The recovery path when deliveries were lost: Next.js then re-reads every
   * page Drupal manages. Returns the number of events queued.
   */
  public static function enqueueAll(): int {
    $storage = \Drupal::entityTypeManager()->getStorage('node');
    $ids = $storage->getQuery()->accessCheck(FALSE)->condition('type', self::BUNDLES, 'IN')->execute();
    $count = 0;
    foreach ($storage->loadMultiple($ids) as $node) {
      if ($event = self::forNode($node)) {
        self::enqueue($event);
        $count++;
      }
    }
    return $count;
  }

  /**
   * Wait before retry $attempt (1-based): 1, 2, 4 … minutes, at most an hour.
   */
  public static function backoff(int $attempt): int {
    return min(3600, 60 * 2 ** max(0, $attempt - 1));
  }

}
