<?php

namespace Drupal\extension_shield_pilot;

use Drupal\Component\Utility\Html;

/**
 * Text with inline links and emphasis, stored as restricted HTML and
 * published as typed nodes, so the website never renders editor markup.
 *
 * Blocks: p, ul, ol (items hold inline content only). Inline: text, strong,
 * em, code, br, and a with an https/http, mailto or same-site href. Anything
 * else is rejected, never silently dropped. Keep in step with rich-text.ts.
 */
final class RichText {

  const FORMAT = 'pilot_rich';

  const ALLOWED_HTML = '<br> <p> <strong> <em> <code> <a href> <ul> <ol> <li>';

  private const INLINE = ['strong', 'em', 'code', 'a', 'br'];

  /**
   * Parses stored HTML to nodes.
   *
   * @throws \InvalidArgumentException
   *   When the HTML uses anything outside the allowed set.
   */
  public static function toNodes(string $html): array {
    $body = Html::load($html)->getElementsByTagName('body')->item(0);
    $nodes = [];
    foreach ($body->childNodes as $child) {
      if ($child instanceof \DOMText && trim($child->textContent) === '') {
        continue;
      }
      if (!$child instanceof \DOMElement || !in_array($child->tagName, ['p', 'ul', 'ol'], TRUE)) {
        throw new \InvalidArgumentException('Start every block with a paragraph or a list.');
      }
      self::attributes($child);
      if ($child->tagName === 'p') {
        $nodes[] = ['tag' => 'p', 'children' => self::inline($child)];
        continue;
      }
      $items = [];
      foreach ($child->childNodes as $item) {
        if ($item instanceof \DOMText && trim($item->textContent) === '') {
          continue;
        }
        if (!$item instanceof \DOMElement || $item->tagName !== 'li') {
          throw new \InvalidArgumentException('A list may only contain list items.');
        }
        self::attributes($item);
        $items[] = ['tag' => 'li', 'children' => self::inline($item)];
      }
      if (!$items) {
        throw new \InvalidArgumentException('A list needs at least one item.');
      }
      $nodes[] = ['tag' => $child->tagName, 'children' => $items];
    }
    if (!$nodes) {
      throw new \InvalidArgumentException('Enter text.');
    }
    return $nodes;
  }

  /**
   * Serializes nodes (from an import) to the stored HTML.
   */
  public static function toHtml(array $nodes): string {
    $html = self::serialize($nodes);
    // Round-trip: the same rules apply to imported and edited text.
    self::toNodes($html);
    return $html;
  }

  /**
   * The reason the HTML is not allowed, or NULL.
   */
  public static function error(string $html): ?string {
    try {
      self::toNodes($html);
      return NULL;
    }
    catch (\InvalidArgumentException $e) {
      return $e->getMessage();
    }
  }

  public static function isAllowedHref(string $href): bool {
    if (preg_match('/[\s\\\\]/', $href)) {
      return FALSE;
    }
    if (str_starts_with($href, '/')) {
      return !str_starts_with($href, '//');
    }
    if (str_starts_with($href, 'mailto:')) {
      return (bool) filter_var(substr($href, 7), FILTER_VALIDATE_EMAIL);
    }
    return filter_var($href, FILTER_VALIDATE_URL) !== FALSE &&
      in_array(parse_url($href, PHP_URL_SCHEME), ['http', 'https'], TRUE);
  }

  private static function inline(\DOMNode $parent): array {
    $children = [];
    foreach ($parent->childNodes as $child) {
      if ($child instanceof \DOMText) {
        if ($child->textContent !== '') {
          $children[] = $child->textContent;
        }
        continue;
      }
      if (!$child instanceof \DOMElement || !in_array($child->tagName, self::INLINE, TRUE)) {
        throw new \InvalidArgumentException('Use only bold, italic, code and links inside text.');
      }
      $href = self::attributes($child);
      if ($child->tagName === 'br') {
        $children[] = ['tag' => 'br'];
        continue;
      }
      $inner = self::inline($child);
      $children[] = $child->tagName === 'a'
        ? ['tag' => 'a', 'href' => $href, 'children' => $inner]
        : ['tag' => $child->tagName, 'children' => $inner];
    }
    if (!$children) {
      throw new \InvalidArgumentException('Remove the empty paragraph, list item or formatting.');
    }
    return $children;
  }

  /**
   * Rejects every attribute except a link's href, and returns that href.
   */
  private static function attributes(\DOMElement $element): ?string {
    $href = NULL;
    foreach ($element->attributes as $attribute) {
      if ($element->tagName !== 'a' || $attribute->name !== 'href') {
        throw new \InvalidArgumentException("Remove the {$attribute->name} attribute.");
      }
      $href = $attribute->value;
    }
    if ($element->tagName === 'a' && ($href === NULL || !self::isAllowedHref($href))) {
      throw new \InvalidArgumentException('Links must be https://, mailto: or a site path beginning with /.');
    }
    return $href;
  }

  private static function serialize(array $nodes): string {
    $html = '';
    foreach ($nodes as $node) {
      if (is_string($node)) {
        $html .= Html::escape($node);
        continue;
      }
      $tag = $node['tag'] ?? '';
      if (!in_array($tag, ['p', 'ul', 'ol', 'li', ...self::INLINE], TRUE)) {
        throw new \InvalidArgumentException("Unsupported tag $tag.");
      }
      if ($tag === 'br') {
        $html .= '<br>';
        continue;
      }
      $open = $tag === 'a' ? '<a href="' . Html::escape((string) ($node['href'] ?? '')) . '">' : "<$tag>";
      $html .= $open . self::serialize((array) ($node['children'] ?? [])) . "</$tag>";
    }
    return $html;
  }

}
