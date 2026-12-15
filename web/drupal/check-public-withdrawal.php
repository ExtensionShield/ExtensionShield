<?php

/**
 * @file
 * Local end-to-end checks for removing published Drupal content from Next.js.
 * Run with an empty publish queue and a Drupal-mode Next.js server.
 *
 *   ddev drush php:script pilot/check-public-withdrawal.php
 */

use Drupal\Core\Site\Settings;
use Drupal\file\Entity\File;
use Drupal\extension_shield_pilot\EditorialModel;
use Drupal\extension_shield_pilot\PublishEvents;
use Drupal\node\Entity\Node;

$publishUrl = Settings::get('extension_shield_pilot_publish_url');
$parts = parse_url($publishUrl ?? '');
if (($parts['host'] ?? '') !== 'host.docker.internal' || ($parts['scheme'] ?? '') !== 'http' ||
    ($parts['path'] ?? '') !== '/api/drupal/publish' || !isset($parts['port'])) {
  throw new \RuntimeException('This check requires the local DDEV publish endpoint.');
}
$port = getenv('PILOT_CHECK_NEXT_PORT') ?: $parts['port'];
if (!filter_var($port, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1024, 'max_range' => 65535]])) {
  throw new \RuntimeException('Provide a valid local Next.js port.');
}
$origin = 'http://host.docker.internal:' . $port;
if ((int) $port !== $parts['port']) {
  new Settings(array_replace(Settings::getAll(), ['extension_shield_pilot_publish_url' => $origin . '/api/drupal/publish']));
}
$client = \Drupal::httpClient();
$get = static fn (string $path) => $client->get($origin . $path, [
  'allow_redirects' => FALSE,
  'http_errors' => FALSE,
  'timeout' => 15,
]);
$check = static function (string $label, bool $ok): void {
  if (!$ok) {
    throw new \RuntimeException($label);
  }
  echo "PASS $label\n";
};
$queue = \Drupal::queue(PublishEvents::QUEUE);
if ($queue->numberOfItems()) {
  throw new \RuntimeException('Use an empty publish queue for this check.');
}
$worker = \Drupal::service('plugin.manager.queue_worker')->createInstance(PublishEvents::QUEUE);
$deliver = static function (array $expected) use ($queue, $worker, $check): void {
  $item = $queue->claimItem();
  if (!$item) {
    throw new \RuntimeException('The expected event was not queued.');
  }
  if ($item->data['event'] !== $expected) {
    $queue->releaseItem($item);
    throw new \RuntimeException('The publish queue returned an unexpected event.');
  }
  $worker->processItem($item->data);
  $queue->deleteItem($item);
  $check("the {$expected['action']} event was delivered", $queue->numberOfItems() === 0);
};

$templates = Node::loadMultiple(\Drupal::entityQuery('node')->accessCheck(FALSE)
  ->condition('type', 'guide')->condition('field_pilot_slug', 'manifest-v3-extension-security')
  ->execute());
$template = reset($templates);
if (!$template instanceof Node) {
  throw new \RuntimeException('Import the published guide fixtures before running this check.');
}

$slug = 'local-withdrawal-check-' . bin2hex(random_bytes(8));
$path = "/guides/$slug";
$node = Node::create([
  'type' => 'guide',
  'uid' => $template->getOwnerId(),
  'title' => $template->label(),
  'field_pilot_slug' => $slug,
  'field_pilot_summary' => $template->get('field_pilot_summary')->value,
  EditorialModel::field('collection') => 'guide',
  EditorialModel::field('category') => $template->get(EditorialModel::field('category'))->target_id,
  'moderation_state' => 'published',
]);
EditorialModel::write($node, EditorialModel::GUIDE, EditorialModel::guide($template));
$event = ['action' => 'publish', 'collection' => 'guide', 'slug' => $slug];

try {
  $node->save();
  $deliver($event);
  $check('published guide returns 200', $get($path)->getStatusCode() === 200);
  $check('published guide appears in the index', str_contains((string) $get('/guides')->getBody(), $path));
  $check('published guide appears in the sitemap', str_contains((string) $get('/sitemaps/articles.xml')->getBody(), $path));

  $node->delete();
  $event['action'] = 'withdraw';
  $deliver($event);
  $check('deleted guide returns 404', $get($path)->getStatusCode() === 404);
  $index = $get('/guides');
  $check('deleted guide leaves the index', $index->getStatusCode() === 200 && !str_contains((string) $index->getBody(), $path));
  $sitemap = $get('/sitemaps/articles.xml');
  $check('deleted guide leaves the sitemap', $sitemap->getStatusCode() === 200 && !str_contains((string) $sitemap->getBody(), $path));
}
finally {
  if ($node->id() && ($saved = Node::load($node->id()))) {
    $saved->delete();
  }
}

$imageField = EditorialModel::field('image');
$pages = Node::loadMultiple(\Drupal::entityQuery('node')->accessCheck(FALSE)
  ->condition('type', 'pilot_page')->condition('status', 1)->exists($imageField)->range(0, 1)->execute());
$page = reset($pages);
$original = $page ? $page->get($imageField)->entity : NULL;
if (!$original) {
  throw new \RuntimeException('Import a published Basic page with a header image before running this check.');
}
$filename = 'local-withdrawal-check-' . bin2hex(random_bytes(8)) . '-' . $original->getFilename();
$uri = \Drupal::service('file_system')->copy($original->getFileUri(), "private://pilot/$filename");
$file = File::create(['uri' => $uri, 'filename' => $filename, 'filemime' => $original->getMimeType()]);
$mediaPage = NULL;
try {
  $file->setPermanent();
  $file->save();
  $mediaPage = Node::create(['type' => 'pilot_page', 'title' => $page->label(), 'moderation_state' => 'published']);
  $copy = EditorialModel::page($page);
  $copy['path'] = '/local-media-withdrawal-check-' . bin2hex(random_bytes(8));
  EditorialModel::write($mediaPage, EditorialModel::PAGE, $copy, static fn (): int => (int) $file->id());
  $mediaPage->setSyncing(TRUE);
  $mediaPage->save();

  $direct = "/_web/media/{$file->uuid()}/$filename";
  $optimized = '/_next/image?' . http_build_query(['url' => $direct, 'w' => 640, 'q' => 75]);
  $served = $get($direct);
  $check('published Drupal media is served directly', $served->getStatusCode() === 200);
  $cache = $served->getHeaderLine('Cache-Control');
  $check('published Drupal media has a short cache without stale serving', str_contains($cache, 'max-age=60') &&
    str_contains($cache, 'must-revalidate') && !str_contains($cache, 'stale'));
  $check('published Drupal media is excluded from the optimizer', $get($optimized)->getStatusCode() === 400);

  $mediaPage->set('moderation_state', 'withdrawn');
  $mediaPage->setNewRevision();
  $mediaPage->save();
  $check('withdrawn Drupal media returns 404 at the origin', $get($direct)->getStatusCode() === 404);
  $check('the optimizer serves no copy after withdrawal', $get($optimized)->getStatusCode() === 400);
}
finally {
  if ($mediaPage?->id() && ($saved = Node::load($mediaPage->id()))) {
    $saved->delete();
  }
  if ($file->id() && File::load($file->id())) {
    $file->delete();
  }
}
