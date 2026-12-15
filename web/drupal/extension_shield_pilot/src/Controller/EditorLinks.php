<?php

namespace Drupal\extension_shield_pilot\Controller;

use Drupal\Core\Controller\ControllerBase;
use Drupal\Core\Routing\TrustedRedirectResponse;
use Drupal\Core\Site\Settings;
use Drupal\extension_shield_pilot\EditorialModel;
use Drupal\extension_shield_pilot\PreviewToken;
use Drupal\node\NodeInterface;

/**
 * Sends editors to the public website instead of Drupal's own page.
 *
 * Drupal is only the back office here; visitors see the Next.js site. So
 * "View" opens the live page there, and "Preview on website" and "Latest
 * version" open the last saved revision there, in the real design. Drupal
 * renders no page of its own for this content.
 */
final class EditorLinks extends ControllerBase {

  public static function siteUrl(): ?string {
    $url = Settings::get('extension_shield_pilot_site_url');
    return is_string($url) && preg_match('#^https?://[^/?\#]+$#', $url) ? $url : NULL;
  }

  public static function previewUrl(): ?string {
    $url = Settings::get('extension_shield_pilot_preview_url');
    if (is_string($url) && preg_match('#^https://[a-z0-9.-]+(?::[0-9]+)?$#iD', $url)) {
      return $url;
    }
    // DDEV uses the local Next.js server for both View and Preview.
    $site = self::siteUrl();
    return $site && preg_match('#^http://(?:127\.0\.0\.1|localhost)(?::[0-9]+)?$#D', $site) ? $site : NULL;
  }

  /**
   * The public path for a node, or NULL for bundles the site does not show.
   */
  public static function publicPath(NodeInterface $node): ?string {
    return match ($node->bundle()) {
      'guide' => EditorialModel::path($node),
      'pilot_page' => $node->get(EditorialModel::field('page_path'))->value,
      'homepage' => '/',
      default => NULL,
    };
  }

  /**
   * Replaces node/{node}: the live page when published, else the preview.
   */
  public function view(NodeInterface $node) {
    $site = self::siteUrl();
    $path = self::publicPath($node);
    if (!$site || !$path) {
      $this->messenger()->addError($this->t('The website address is not configured, so this entry cannot be opened there.'));
      return $this->redirect('entity.node.edit_form', ['node' => $node->id()]);
    }
    if (!$node->isPublished() && $node->access('update')) {
      return $this->preview($node);
    }
    return $this->redirectTo($site . $path);
  }

  /**
   * Opens the latest saved revision on the website, valid for ten minutes.
   */
  public function preview(NodeInterface $node) {
    $site = self::previewUrl();
    if (!$site || !PreviewToken::secret() || !self::publicPath($node)) {
      $this->messenger()->addError($this->t('Website preview is not configured.'));
      return $this->redirect('entity.node.edit_form', ['node' => $node->id()]);
    }
    $storage = $this->entityTypeManager()->getStorage('node');
    $vid = (int) $storage->getLatestRevisionId($node->id());
    $token = PreviewToken::sign((int) $node->id(), $vid);
    $response = $this->redirectTo($site . '/api/preview#' . $token);
    $response->headers->set('Referrer-Policy', 'no-referrer');
    return $response;
  }

  private function redirectTo(string $url): TrustedRedirectResponse {
    $response = new TrustedRedirectResponse($url, 303);
    $response->headers->set('Cache-Control', 'private, no-store');
    $response->getCacheableMetadata()->setCacheMaxAge(0);
    return $response;
  }

}
