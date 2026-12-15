<?php

namespace Drupal\extension_shield_pilot\Controller;

use Drupal\Core\Controller\ControllerBase;
use Drupal\extension_shield_pilot\EditorialModel;
use Drupal\extension_shield_pilot\PreviewToken;
use Drupal\node\NodeInterface;
use Drupal\file\FileInterface;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

/**
 * Delivers published default revisions for the Next.js public site.
 */
final class PublishedGuides extends ControllerBase {

  public function homepage(): JsonResponse {
    $node = $this->onePublished('homepage');
    return $this->response($node ? self::homepagePayload($node) : NULL);
  }

  public static function homepagePayload(NodeInterface $node): array {
    return [
      'contractVersion' => 1,
      'status' => 'published',
      'collection' => 'homepage',
      'title' => $node->label(),
    ] + EditorialModel::read($node, EditorialModel::HOME);
  }

  /**
   * Index entries for one collection, newest first.
   */
  public function listing(string $collection): JsonResponse {
    $items = array_map(function (NodeInterface $node): array {
      $guide = EditorialModel::guide($node);
      return [
        'slug' => $node->get('field_pilot_slug')->value,
        'path' => EditorialModel::path($node),
        'title' => $node->label(),
        'description' => $node->get('field_pilot_summary')->value,
        'category' => EditorialModel::category($node),
        'datePublished' => $guide['datePublished'] ?? NULL,
        'dateModified' => $guide['dateModified'] ?? NULL,
      ] + (isset($guide['readingTimeMinutes']) ? ['readingTimeMinutes' => $guide['readingTimeMinutes']] : []);
    }, $this->published('guide', $this->collectionKey($collection)));
    usort($items, static fn (array $a, array $b): int => [$b['datePublished'], $a['slug']] <=> [$a['datePublished'], $b['slug']]);
    return $this->response($items);
  }

  public function article(string $collection, string $slug): JsonResponse {
    $key = $this->collectionKey($collection);
    $node = $this->onePublished('guide', $key, $slug);
    return $this->response($node ? self::articlePayload($node) : NULL);
  }

  public static function articlePayload(NodeInterface $node): array {
    $payload = [
      'contractVersion' => 1,
      'id' => $node->uuid(),
      'revisionId' => (string) $node->getRevisionId(),
      'status' => 'published',
      'collection' => EditorialModel::collection($node),
      'slug' => $node->get('field_pilot_slug')->value,
      'path' => EditorialModel::path($node),
      'title' => $node->label(),
      'description' => $node->get('field_pilot_summary')->value,
      'category' => EditorialModel::category($node),
    ];
    if ($searchTitle = $node->get(EditorialModel::field('search_title'))->value) {
      $payload['searchTitle'] = $searchTitle;
    }
    return $payload + array_intersect_key(EditorialModel::guide($node), EditorialModel::GUIDE);
  }

  /**
   * A published basic page by its public path (?path=/open-source).
   */
  public function page(Request $request): JsonResponse {
    $path = (string) $request->query->get('path', '');
    if (!EditorialModel::isBasicPagePath($path)) {
      return $this->response(NULL);
    }
    $node = $this->onePublished('pilot_page', NULL, NULL, $path);
    return $this->response($node ? self::pagePayload($node) : NULL);
  }

  public static function pagePayload(NodeInterface $node): array {
    return [
      'contractVersion' => 1,
      'id' => $node->uuid(),
      'revisionId' => (string) $node->getRevisionId(),
      'status' => 'published',
      'title' => $node->label(),
    ] + EditorialModel::page($node);
  }

  /**
   * One saved revision for "Preview on website".
   *
   * Needs the reader's credentials (like every endpoint here) AND a valid
   * preview token in the X-Preview-Token header, which only an editor with
   * update access can obtain and which expires after ten minutes.
   */
  public function preview(Request $request): JsonResponse {
    $claims = PreviewToken::verify((string) $request->headers->get('X-Preview-Token', ''));
    if (!$claims) {
      return new JsonResponse(['error' => 'invalid or expired preview token'], 403, ['Cache-Control' => 'private, no-store']);
    }
    $storage = $this->entityTypeManager()->getStorage('node');
    $node = $storage->loadRevision($claims['vid']);
    if (!$node instanceof NodeInterface || (int) $node->id() !== $claims['nid']) {
      return $this->response(NULL);
    }
    [$kind, $content] = match ($node->bundle()) {
      'guide' => ['article', self::articlePayload($node)],
      'pilot_page' => ['page', self::pagePayload($node)],
      'homepage' => ['homepage', self::homepagePayload($node)],
      default => [NULL, NULL],
    };
    if (!$kind) {
      return $this->response(NULL);
    }
    return $this->response([
      'kind' => $kind,
      'path' => $kind === 'homepage' ? '/' : $content['path'],
      'revisionId' => (string) $node->getRevisionId(),
      'moderationState' => $node->hasField('moderation_state') ? $node->get('moderation_state')->value : NULL,
      'content' => $content,
    ]);
  }

  /**
   * An image from private storage, for the website's /_web/media route.
   *
   * Only while a published page uses it as its header image, or when the
   * X-Preview-Token names a revision that does. Drupal serves no other way
   * to the files: they are private and visitors have no Drupal access.
   */
  public function media(Request $request, string $uuid, string $name): BinaryFileResponse|JsonResponse {
    $files = $this->entityTypeManager()->getStorage('file')->loadByProperties(['uuid' => $uuid]);
    $file = reset($files);
    if (!$file instanceof FileInterface || $file->getFilename() !== $name || !$file->isPermanent() ||
        !str_starts_with($file->getFileUri(), 'private://') ||
        !in_array($file->getMimeType(), ['image/webp', 'image/png', 'image/jpeg'], TRUE)) {
      return $this->response(NULL);
    }
    $field = EditorialModel::field('image');
    $uses = static fn (NodeInterface $node): bool => $node->hasField($field) && (int) $node->get($field)->target_id === (int) $file->id();

    $allowed = (bool) array_filter($this->published('pilot_page'), $uses);
    if (!$allowed && ($claims = PreviewToken::verify((string) $request->headers->get('X-Preview-Token', '')))) {
      $revision = $this->entityTypeManager()->getStorage('node')->loadRevision($claims['vid']);
      $allowed = $revision instanceof NodeInterface && (int) $revision->id() === $claims['nid'] && $uses($revision);
    }
    if (!$allowed) {
      return $this->response(NULL);
    }
    return new BinaryFileResponse($file->getFileUri(), 200, [
      'Content-Type' => $file->getMimeType(),
      'Cache-Control' => 'private, no-store',
      'X-Content-Type-Options' => 'nosniff',
    ], FALSE);
  }

  /**
   * Every published basic page, for the sitemap.
   */
  public function pages(): JsonResponse {
    $items = array_map(static function (NodeInterface $node): array {
      $page = EditorialModel::page($node);
      return ['path' => $page['path'], 'dateModified' => $page['dateModified']];
    }, $this->published('pilot_page'));
    usort($items, static fn (array $a, array $b): int => $a['path'] <=> $b['path']);
    return $this->response(array_values($items));
  }

  private function collectionKey(string $segment): string {
    return array_search($segment, EditorialModel::API_SEGMENTS, TRUE);
  }

  private function response(?array $payload): JsonResponse {
    return new JsonResponse($payload, $payload === NULL ? 404 : 200, ['Cache-Control' => 'private, no-store']);
  }

  private function onePublished(string $bundle, ?string $collection = NULL, ?string $slug = NULL, ?string $path = NULL): ?NodeInterface {
    $nodes = $this->published($bundle, $collection, $slug, $path);
    if (count($nodes) > 1) {
      throw new \UnexpectedValueException('Multiple published revisions for the requested page.');
    }
    return reset($nodes) ?: NULL;
  }

  /**
   * The dedicated read permission exposes only published default revisions.
   */
  private function published(string $bundle, ?string $collection = NULL, ?string $slug = NULL, ?string $path = NULL): array {
    $storage = $this->entityTypeManager()->getStorage('node');
    $query = $storage->getQuery()
      ->accessCheck(FALSE)
      ->condition('type', $bundle)
      ->condition('status', 1);
    if ($bundle === 'guide') {
      $query->sort('field_pilot_slug');
    }
    if ($slug !== NULL) {
      $query->condition('field_pilot_slug', $slug);
    }
    if ($path !== NULL) {
      $query->condition(EditorialModel::field('page_path'), $path);
    }
    return array_filter(
      $storage->loadMultiple($query->execute()),
      static fn (NodeInterface $node): bool => $node->isPublished() && $node->moderation_state->value === 'published' &&
        ($collection === NULL || EditorialModel::collection($node) === $collection),
    );
  }

}
