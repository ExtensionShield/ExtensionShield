<?php

declare(strict_types=1);

namespace Drupal\extension_shield_pilot;

/**
 * Checks a Cloudflare Access token (the Cf-Access-Jwt-Assertion header).
 *
 * Cloudflare Access signs a token for every request it lets through, for an
 * editor who signed in and for the website's service token alike. Checking it
 * here means a request that reaches the host directly, without passing
 * Access, is refused.
 */
final class AccessToken {

  /**
   * @param string $team
   *   The team domain, e.g. example.cloudflareaccess.com.
   * @param string $audience
   *   The application's AUD tag.
   * @param callable(bool): array<string, string> $certs
   *   Returns the team's signing certificates (PEM) by key id. Called with
   *   TRUE when a token names a key it did not return, to fetch them again
   *   (Cloudflare rotates its keys).
   */
  public function __construct(
    private readonly string $team,
    private readonly string $audience,
    private $certs,
  ) {}

  /**
   * TRUE when $token is a valid, current token for this application.
   */
  public function valid(?string $token, ?int $now = NULL): bool {
    $now ??= time();
    if ($token === NULL || strlen($token) > 8192) {
      return FALSE;
    }
    $parts = explode('.', $token);
    if (count($parts) !== 3) {
      return FALSE;
    }
    [$head, $body, $signature] = $parts;
    $header = self::json($head);
    $claims = self::json($body);
    $signature = self::base64url($signature);
    if ($header === NULL || $claims === NULL || $signature === NULL) {
      return FALSE;
    }
    if (($header['alg'] ?? NULL) !== 'RS256' || !is_string($header['kid'] ?? NULL)) {
      return FALSE;
    }
    $cert = ($this->certs)(FALSE)[$header['kid']] ?? ($this->certs)(TRUE)[$header['kid']] ?? NULL;
    $key = is_string($cert) ? @openssl_pkey_get_public($cert) : FALSE;
    if ($key === FALSE || openssl_verify("$head.$body", $signature, $key, OPENSSL_ALGO_SHA256) !== 1) {
      return FALSE;
    }
    if (($claims['iss'] ?? NULL) !== 'https://' . $this->team) {
      return FALSE;
    }
    $audiences = is_array($claims['aud'] ?? NULL) ? $claims['aud'] : [$claims['aud'] ?? NULL];
    if (!in_array($this->audience, $audiences, TRUE)) {
      return FALSE;
    }
    $leeway = 60;
    if (!is_int($claims['exp'] ?? NULL) || $claims['exp'] + $leeway < $now) {
      return FALSE;
    }
    foreach (['nbf', 'iat'] as $claim) {
      if (isset($claims[$claim]) && (!is_int($claims[$claim]) || $claims[$claim] - $leeway > $now)) {
        return FALSE;
      }
    }
    return TRUE;
  }

  /**
   * The team domain, or NULL unless it is a Cloudflare Access team domain.
   */
  public static function team(?string $value): ?string {
    return is_string($value) && preg_match('/^[a-z0-9-]+\.cloudflareaccess\.com$/D', $value) ? $value : NULL;
  }

  /**
   * The signing certificates by key id, from the team's certs document.
   *
   * @return array<string, string>
   */
  public static function parseCerts(string $json): array {
    $data = json_decode($json, TRUE);
    $certs = [];
    foreach (is_array($data['public_certs'] ?? NULL) ? $data['public_certs'] : [] as $entry) {
      if (is_string($entry['kid'] ?? NULL) && is_string($entry['cert'] ?? NULL)) {
        $certs[$entry['kid']] = $entry['cert'];
      }
    }
    return $certs;
  }

  private static function base64url(string $value): ?string {
    if ($value === '' || !preg_match('/^[A-Za-z0-9_-]+$/D', $value)) {
      return NULL;
    }
    $decoded = base64_decode(strtr($value, '-_', '+/'), TRUE);
    return $decoded === FALSE ? NULL : $decoded;
  }

  private static function json(string $value): ?array {
    $decoded = self::base64url($value);
    $data = $decoded === NULL ? NULL : json_decode($decoded, TRUE);
    return is_array($data) ? $data : NULL;
  }

}
