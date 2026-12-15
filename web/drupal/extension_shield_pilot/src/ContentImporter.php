<?php

namespace Drupal\extension_shield_pilot;

use Drupal\Core\File\FileSystemInterface;
use Drupal\file\Entity\File;
use Drupal\node\Entity\Node;
use Drupal\node\NodeInterface;

/**
 * Imports already-public copy (Articles and Basic pages) through the same
 * approval steps an editor's change takes.
 *
 * - Each entry is matched by its stable source id, never by title.
 * - An entry whose latest revision differs from what the import last wrote
 *   was edited in Drupal. It is left alone and reported, unless it is named
 *   in $replace; the edited copy then stays in the revision history.
 * - Unchanged content adds no revision.
 * - Changed content becomes a new revision, moved writer draft → review →
 *   approve → publish, so the publish event refreshes the website.
 * - Retired score wording is refused before anything is saved.
 */
final class ContentImporter {

  /** @var \Drupal\user\UserInterface[] */
  private array $users = [];

  /**
   * @param string[] $replace
   *   Slugs or paths of edited entries to overwrite on purpose.
   * @param string|null $mediaDir
   *   Where the images named by the records are (bundled beside the JSON).
   * @param string|null $account
   *   A hosted site's identified import account, which takes every approval
   *   step and needs the Writer, Reviewer and Publisher roles. Without it, the
   *   local test accounts (pilot_writer and the others) take one step each.
   */
  public function __construct(private readonly array $replace = [], private readonly ?string $mediaDir = NULL, ?string $account = NULL) {
    if ($account !== NULL) {
      $user = user_load_by_name($account) ?: throw new \LogicException("The import account $account is missing.");
      foreach (['writer', 'reviewer', 'publisher'] as $role) {
        if (!$user->hasRole("pilot_$role")) {
          throw new \LogicException("The import account $account needs the pilot_$role role.");
        }
        $this->users[$role] = $user;
      }
      return;
    }
    foreach (['writer', 'reviewer', 'publisher'] as $role) {
      $this->users[$role] = user_load_by_name("pilot_$role") ?: throw new \LogicException("Run the seed first: pilot_$role is missing.");
    }
  }

  /**
   * @return string[]
   *   One report line per article.
   */
  public function articles(array $articles): array {
    $terms = \Drupal::entityTypeManager()->getStorage('taxonomy_term');
    return array_map(fn (array $article): string => $this->sync('guide', $article['slug'], $article, function (NodeInterface $node) use ($article, $terms): void {
      $match = $terms->loadByProperties(['vid' => 'article_categories', 'field_pilot_key' => $article['categoryKey']]);
      if (count($match) !== 1) {
        throw new \LogicException("Unknown category '{$article['categoryKey']}'. Add it to EditorialModel::CATEGORIES first.");
      }
      $node->setTitle($article['title']);
      $node->set('field_pilot_slug', $article['slug']);
      $node->set('field_pilot_summary', $article['description']);
      $node->set(EditorialModel::field('search_title'), $article['searchTitle'] ?? NULL);
      $node->set(EditorialModel::field('collection'), $article['collection']);
      $node->set(EditorialModel::field('category'), reset($match)->id());
      EditorialModel::write($node, EditorialModel::GUIDE, $article);
      if ($node->isNew()) {
        $node->setCreatedTime(strtotime($article['datePublished'] . 'T00:00:00Z'));
      }
    }), $articles);
  }

  /**
   * @return string[]
   *   One report line per page.
   */
  public function pages(array $pages): array {
    return array_map(fn (array $page): string => $this->sync('pilot_page', $page['path'], $page, function (NodeInterface $node) use ($page): void {
      $node->setTitle($page['title']);
      EditorialModel::write($node, EditorialModel::PAGE, $page, $this->file(...));
    }), $pages);
  }

  private function sync(string $bundle, string $key, array $record, callable $apply): string {
    if (($hit = RetiredScoreCopy::match($record)) !== NULL) {
      throw new \DomainException("$key: retired score wording \"$hit\". Fix the source copy and export again.");
    }
    $nodes = \Drupal::entityTypeManager()->getStorage('node');
    $ids = $nodes->getQuery()->accessCheck(FALSE)->condition('type', $bundle)
      ->condition(EditorialModel::field('source_id'), $record['sourceId'])->execute();
    if (count($ids) > 1) {
      throw new \LogicException("$key: more than one entry has this source.");
    }

    // The content this source should produce, built in memory for comparison.
    $expected = Node::create(['type' => $bundle]);
    $apply($expected);
    $expectedHash = EditorialModel::editorialHash($expected);

    if (!$ids) {
      // A slug or path an editor already used is refused by validation.
      $node = Node::create(['type' => $bundle, 'uid' => $this->users['writer']->id()]);
      $apply($node);
      $this->stamp($node, $record, $expectedHash);
      return "$key: created and published (revision " . $this->advance($node, 'create from the published site.') . ')';
    }

    $latest = $nodes->loadRevision($nodes->getLatestRevisionId(reset($ids)));
    $currentHash = EditorialModel::editorialHash($latest);
    $replace = in_array($key, $this->replace, TRUE);
    if ($latest->get(EditorialModel::field('import_hash'))->value !== $currentHash && !$replace) {
      return "$key: SKIPPED, edited in Drupal since the last import (revision {$latest->getRevisionId()}).";
    }
    if ($currentHash === $expectedHash && $latest->isDefaultRevision() && $latest->moderation_state->value === 'published') {
      // Same published content. A source that changed only outside the
      // imported fields is recorded without a new revision.
      if ($latest->get(EditorialModel::field('source_hash'))->value !== $record['sourceHash']) {
        $latest->set(EditorialModel::field('source_hash'), $record['sourceHash']);
        $latest->setNewRevision(FALSE);
        $latest->setSyncing(TRUE);
        $latest->save();
      }
      return "$key: unchanged";
    }

    $apply($latest);
    $this->stamp($latest, $record, $expectedHash);
    $why = 'update from the published site.' . ($replace ? " Replaces Drupal revision {$latest->getRevisionId()} on request." : '');
    return "$key: updated and published (revision " . $this->advance($latest, $why) . ')';
  }

  /**
   * The managed file for an image record (/_web/img/<name>), stored once in
   * private storage under its content hash.
   */
  private function file(string $src): int {
    if (!preg_match('#^/_web/img/([a-z0-9-]+\.(?:webp|png|jpe?g))$#D', $src, $m) || !$this->mediaDir || !is_file("$this->mediaDir/$m[1]")) {
      throw new \LogicException("Image $src is not in the bundle's media folder.");
    }
    $path = "$this->mediaDir/$m[1]";
    $uri = 'private://pilot/' . substr(hash_file('sha256', $path), 0, 12) . '-' . $m[1];
    $files = \Drupal::entityTypeManager()->getStorage('file');
    if ($existing = $files->loadByProperties(['uri' => $uri])) {
      return (int) reset($existing)->id();
    }
    $fs = \Drupal::service('file_system');
    $directory = 'private://pilot';
    $fs->prepareDirectory($directory, FileSystemInterface::CREATE_DIRECTORY);
    $fs->copy($path, $uri);
    // Temporary and owned by the writer until the page that uses it is saved,
    // as with an upload in the editor; the file field then makes it permanent.
    $file = File::create(['uri' => $uri, 'filename' => $m[1], 'uid' => $this->users['writer']->id()]);
    $file->setTemporary();
    $file->save();
    return (int) $file->id();
  }

  private function stamp(NodeInterface $node, array $record, string $hash): void {
    $node->set(EditorialModel::field('source_id'), $record['sourceId']);
    $node->set(EditorialModel::field('source_hash'), $record['sourceHash']);
    $node->set(EditorialModel::field('import_hash'), $hash);
  }

  /**
   * Saves the node as each role in turn; returns the published revision id.
   */
  private function advance(NodeInterface $node, string $why): int {
    $nodes = \Drupal::entityTypeManager()->getStorage('node');
    $switcher = \Drupal::service('account_switcher');
    $steps = [
      ['writer', 'draft', "Import: $why"],
      ['writer', 'review', 'Import: submit for review.'],
      ['reviewer', 'approved', 'Import: approve.'],
      ['publisher', 'published', 'Import: publish.'],
    ];
    foreach ($steps as $i => [$role, $state, $log]) {
      $switcher->switchTo($this->users[$role]);
      try {
        $revision = $i === 0 ? $node : $nodes->loadRevision($nodes->getLatestRevisionId($node->id()));
        if (!$revision->isNew()) {
          $revision->setNewRevision();
        }
        $revision->setRevisionUserId($this->users[$role]->id());
        $revision->setRevisionLogMessage($log);
        $revision->set('moderation_state', $state);
        $violations = $revision->validate();
        if (count($violations)) {
          throw new \DomainException($violations[0]->getPropertyPath() . ': ' . strip_tags((string) $violations[0]->getMessage()));
        }
        $revision->save();
        $node = $revision;
      }
      finally {
        $switcher->switchBack();
      }
    }
    return (int) $node->getRevisionId();
  }

}
