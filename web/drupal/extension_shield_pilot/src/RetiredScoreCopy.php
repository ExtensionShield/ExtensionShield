<?php

namespace Drupal\extension_shield_pilot;

/**
 * Copy that was retired when the public report moved to verdicts.
 */
final class RetiredScoreCopy {

  private const PATTERN = '/0\s*[–-]\s*100|\b\d{1,3}\s*\/\s*100\b|\b(security|risk|privacy|governance) score|scored? (below|above)|median score|mean score|34\s*\/\s*33\s*\/\s*33|\br\s*=\s*-?0\.\d|calibrated|\/extension-risk-score/iu';

  public static function match(mixed $value): ?string {
    if (is_string($value)) {
      return preg_match(self::PATTERN, $value, $hit) ? $hit[0] : NULL;
    }
    if (!is_array($value)) {
      return NULL;
    }
    if (in_array($value['tag'] ?? NULL, ['p', 'li'], TRUE) &&
        ($hit = self::match(self::text($value))) !== NULL) {
      return $hit;
    }
    foreach ($value as $item) {
      if (($hit = self::match($item)) !== NULL) {
        return $hit;
      }
    }
    return NULL;
  }

  private static function text(string|array $node): string {
    if (is_string($node)) {
      return $node;
    }
    return ($node['tag'] ?? NULL) === 'br' ? ' ' : implode('', array_map(self::text(...), $node['children'] ?? []));
  }

}
