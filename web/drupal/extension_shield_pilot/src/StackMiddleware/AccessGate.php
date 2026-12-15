<?php

declare(strict_types=1);

namespace Drupal\extension_shield_pilot\StackMiddleware;

use Drupal\Core\Cache\CacheBackendInterface;
use Drupal\Core\Lock\LockBackendInterface;
use Drupal\Core\Site\Settings;
use Drupal\extension_shield_pilot\AccessToken;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\HttpKernelInterface;

/**
 * Refuses every request that did not come through Cloudflare Access.
 *
 * On when extension_shield_pilot_access_team and
 * extension_shield_pilot_access_aud are set (the hosted site); off locally.
 * Runs before the page cache, so nothing is served without a valid token.
 */
final class AccessGate implements HttpKernelInterface {

  private const CACHE_ID = 'extension_shield_pilot:access_certs';

  public function __construct(
    private readonly HttpKernelInterface $app,
    private readonly CacheBackendInterface $cache,
    private readonly LockBackendInterface $lock,
  ) {}

  public function handle(Request $request, int $type = self::MAIN_REQUEST, bool $catch = TRUE): Response {
    $team = AccessToken::team(Settings::get('extension_shield_pilot_access_team'));
    $audience = Settings::get('extension_shield_pilot_access_aud');
    if (Settings::get('extension_shield_pilot_access_team') === NULL && $audience === NULL) {
      return $this->app->handle($request, $type, $catch);
    }
    // Set but not valid: refuse everything rather than run unguarded.
    if ($type === self::MAIN_REQUEST) {
      $token = $request->headers->get('Cf-Access-Jwt-Assertion');
      $ok = $team !== NULL && is_string($audience) && $audience !== ''
        && (new AccessToken($team, $audience, fn (bool $refresh): array => $this->certs($team, $refresh)))->valid($token);
      if (!$ok) {
        return new Response('Forbidden', 403, [
          'Content-Type' => 'text/plain; charset=utf-8',
          'Cache-Control' => 'no-store',
        ]);
      }
    }
    return $this->app->handle($request, $type, $catch);
  }

  /**
   * The team's signing certificates, cached for an hour.
   *
   * With $refresh (a token named an unknown key, as after a key rotation),
   * fetched again, but at most once a minute, so forged key ids cannot turn
   * into a stream of fetches.
   *
   * @return array<string, string>
   */
  private function certs(string $team, bool $refresh = FALSE): array {
    $cached = $this->cache->get(self::CACHE_ID, TRUE);
    $previous = $cached && ($cached->data['team'] ?? NULL) === $team ? $cached->data : NULL;
    // An expired entry still lends its keys if a fetch fails.
    $fresh = $cached && $cached->valid;
    if ($previous && $fresh && (!$refresh || time() - ($previous['fetched'] ?? 0) < 60)) {
      return $previous['certs'];
    }
    // One request fetches; the others use what is cached meanwhile.
    if (!$this->lock->acquire(self::CACHE_ID, 10)) {
      return $previous['certs'] ?? [];
    }
    try {
      $context = stream_context_create(['http' => ['timeout' => 5]]);
      $json = @file_get_contents("https://$team/cdn-cgi/access/certs", FALSE, $context);
      $certs = is_string($json) ? AccessToken::parseCerts($json) : [];
      // A failed fetch keeps the keys we had, so it cannot lock editors out,
      // and is retried after a minute rather than on every request.
      $kept = $certs ?: ($previous['certs'] ?? []);
      $this->cache->set(self::CACHE_ID, ['team' => $team, 'certs' => $kept, 'fetched' => time()], time() + ($certs ? 3600 : 60));
      return $kept;
    }
    finally {
      $this->lock->release(self::CACHE_ID);
    }
  }

}
