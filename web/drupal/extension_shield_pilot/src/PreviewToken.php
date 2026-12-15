<?php

namespace Drupal\extension_shield_pilot;

use Drupal\Core\Site\Settings;

/**
 * Short-lived signed tokens for "Preview on website".
 *
 * A token names one node revision and expires after TTL seconds. It is
 * signed with HMAC-SHA256 and a secret shared only with the Next.js server
 * (extension_shield_pilot_preview_secret / DRUPAL_PREVIEW_SECRET). The
 * format matches web/src/content/preview-token.ts:
 *   base64url(JSON {"nid","vid","exp"}) . "." . base64url(HMAC)
 */
final class PreviewToken {

  public const TTL = 600;

  public static function secret(): ?string {
    $secret = Settings::get('extension_shield_pilot_preview_secret');
    return is_string($secret) && strlen($secret) >= 32 ? $secret : NULL;
  }

  public static function sign(int $nid, int $vid, ?int $now = NULL): string {
    $secret = self::secret() ?? throw new \LogicException('Set extension_shield_pilot_preview_secret (32+ characters).');
    $body = self::encode(json_encode(['nid' => $nid, 'vid' => $vid, 'exp' => ($now ?? time()) + self::TTL]));
    return $body . '.' . self::encode(hash_hmac('sha256', $body, $secret, TRUE));
  }

  /**
   * Returns ['nid' => int, 'vid' => int] for a valid, unexpired token.
   */
  public static function verify(string $token, ?int $now = NULL): ?array {
    $secret = self::secret();
    if (!$secret || strlen($token) > 512 || substr_count($token, '.') !== 1) {
      return NULL;
    }
    [$body, $mac] = explode('.', $token);
    if (!hash_equals(self::encode(hash_hmac('sha256', $body, $secret, TRUE)), $mac)) {
      return NULL;
    }
    $data = json_decode(self::decode($body) ?? '', TRUE);
    $now ??= time();
    if (!is_array($data) || !is_int($data['nid'] ?? NULL) || !is_int($data['vid'] ?? NULL) || !is_int($data['exp'] ?? NULL)
      || $data['exp'] < $now || $data['exp'] > $now + self::TTL + 60) {
      return NULL;
    }
    return ['nid' => $data['nid'], 'vid' => $data['vid']];
  }

  private static function encode(string $raw): string {
    return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
  }

  private static function decode(string $text): ?string {
    $raw = base64_decode(strtr($text, '-_', '+/'), TRUE);
    return $raw === FALSE ? NULL : $raw;
  }

}
