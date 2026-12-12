<?php

namespace Drupal\extension_shield_pilot\Controller;

use Drupal\Core\Controller\ControllerBase;
use Drupal\node\NodeInterface;
use Symfony\Component\HttpFoundation\JsonResponse;

/**
 * Delivers published default Guide revisions to the local frontend.
 */
final class PublishedGuides extends ControllerBase {

  public function listing(): JsonResponse {
    return new JsonResponse(array_values(array_map(
      static fn (NodeInterface $node): string => $node->get('field_pilot_slug')->value,
      $this->published(),
    )), 200, ['Cache-Control' => 'private, no-store']);
  }

  public function guide(string $slug): JsonResponse {
    $nodes = $this->published($slug);
    if (!$nodes) {
      return new JsonResponse(NULL, 404, ['Cache-Control' => 'private, no-store']);
    }
    if (count($nodes) !== 1) {
      throw new \UnexpectedValueException('Duplicate published Guide slug.');
    }
    $node = reset($nodes);
    $topics = $node->get('field_pilot_topics')->referencedEntities();
    $details = json_decode($node->get('field_pilot_details')->value, TRUE, 64, JSON_THROW_ON_ERROR);

    $payload = [
      'contractVersion' => 1,
      'id' => $node->uuid(),
      'revisionId' => (string) $node->getRevisionId(),
      'status' => 'published',
      'collection' => 'guide',
      'slug' => $slug,
      'path' => "/guides/$slug",
      'title' => $node->label(),
      'description' => $node->get('field_pilot_summary')->value,
      'category' => $topics[0]->label(),
      'topics' => array_map(static fn ($term): string => $term->get('field_pilot_key')->value, $topics),
    ];
    $detailKeys = [
      'datePublished', 'dateModified', 'readingTimeMinutes', 'author',
      'keyFindings', 'sections', 'sources', 'faq', 'internalLinks',
    ];
    return new JsonResponse(
      $payload + array_intersect_key($details, array_flip($detailKeys)),
      200,
      ['Cache-Control' => 'private, no-store'],
    );
  }

  /**
   * The route's dedicated permission replaces broad Drupal node access.
   *
   * Query and load the default revision only. A newer draft/review/approval
   * revision must never shadow a published revision or be returned itself.
   */
  private function published(?string $slug = NULL): array {
    $storage = $this->entityTypeManager()->getStorage('node');
    $query = $storage->getQuery()
      ->accessCheck(FALSE)
      ->condition('type', 'guide')
      ->condition('status', 1)
      ->sort('field_pilot_slug');
    if ($slug !== NULL) {
      $query->condition('field_pilot_slug', $slug);
    }
    return array_filter(
      $storage->loadMultiple($query->execute()),
      static fn (NodeInterface $node): bool => $node->isPublished() && $node->moderation_state->value === 'published',
    );
  }

}
