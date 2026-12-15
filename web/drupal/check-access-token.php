<?php

/**
 * @file
 * Checks AccessToken, the Cloudflare Access token check behind AccessGate,
 * with a key made here: what it accepts and every way it must refuse.
 *
 *   drush php:script check-access-token.php
 */

use Drupal\extension_shield_pilot\AccessToken;

$failed = 0;
$check = static function (string $name, bool $ok) use (&$failed): void {
  echo ($ok ? 'PASS ' : 'FAIL ') . $name . "\n";
  $failed += $ok ? 0 : 1;
};

$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$other = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$csr = openssl_csr_new(['commonName' => 'check'], $key);
openssl_x509_export(openssl_csr_sign($csr, NULL, $key, 1), $cert);

$b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
$team = 'es-check.cloudflareaccess.com';
$aud = 'aud-check';
$now = 1800000000;
$sign = static function (array $claims, array $header = [], $with = NULL) use ($b64, $key): string {
  $header += ['alg' => 'RS256', 'kid' => 'k1', 'typ' => 'JWT'];
  $input = $b64(json_encode($header)) . '.' . $b64(json_encode($claims));
  openssl_sign($input, $signature, $with ?? $key, OPENSSL_ALGO_SHA256);
  return $input . '.' . $b64($signature);
};
$claims = ['iss' => "https://$team", 'aud' => [$aud], 'exp' => $now + 600, 'iat' => $now - 10, 'nbf' => $now - 10, 'sub' => ''];
$token = new AccessToken($team, $aud, static function (bool $refresh) use ($cert): array {
  return ['k1' => $cert];
});

$check('accepts a valid token', $token->valid($sign($claims), $now));
$check('accepts aud as a string', $token->valid($sign(['aud' => $aud] + $claims), $now));
$check('refuses no token', !$token->valid(NULL, $now));
$check('refuses an empty token', !$token->valid('', $now));
$check('refuses garbage', !$token->valid('not.a.token', $now));
$check('refuses a token of two parts', !$token->valid('a.b', $now));
$check('refuses another application', !$token->valid($sign(['aud' => ['other']] + $claims), $now));
$check('refuses another team', !$token->valid($sign(['iss' => 'https://evil.cloudflareaccess.com'] + $claims), $now));
$check('refuses an expired token', !$token->valid($sign(['exp' => $now - 61] + $claims), $now));
$check('refuses a token without exp', !$token->valid($sign(array_diff_key($claims, ['exp' => 1])), $now));
$check('refuses a token from the future', !$token->valid($sign(['nbf' => $now + 120] + $claims), $now));
$check('refuses a token signed by another key', !$token->valid($sign($claims, [], $other), $now));
$check('refuses an unknown key id', !$token->valid($sign($claims, ['kid' => 'k2']), $now));
$check('refuses alg none', !$token->valid($sign($claims, ['alg' => 'none']), $now));
$check('refuses HS256', !$token->valid($sign($claims, ['alg' => 'HS256']), $now));
$unsigned = explode('.', $sign($claims));
$check('refuses an empty signature', !$token->valid($unsigned[0] . '.' . $unsigned[1] . '.', $now));
$check('refuses a changed body', !$token->valid($unsigned[0] . '.' . $b64(json_encode(['aud' => ['other']] + $claims)) . '.' . $unsigned[2], $now));
$check('refuses a very long token', !$token->valid(str_repeat('a', 9000), $now));

// After a key rotation the cached keys lack the new one: fetch again once.
$calls = [];
$rotated = new AccessToken($team, $aud, static function (bool $refresh) use ($cert, &$calls): array {
  $calls[] = $refresh;
  return $refresh ? ['k2' => $cert] : ['k1' => 'stale'];
});
$check('fetches the keys again for a new key id', $rotated->valid($sign($claims, ['kid' => 'k2']), $now) && $calls === [FALSE, TRUE]);
$calls = [];
$rotated->valid($sign($claims, ['kid' => 'k1']), $now);
$check('does not fetch again for a known key id', $calls === [FALSE]);

$check('team accepts a team domain', AccessToken::team($team) === $team);
$check('team refuses another domain', AccessToken::team('evil.example.com') === NULL);
$check('team refuses a URL', AccessToken::team("https://$team") === NULL);
$check('team refuses a look-alike', AccessToken::team('x.cloudflareaccess.com.evil.com') === NULL);
$check('reads the certs document', AccessToken::parseCerts(json_encode(['public_certs' => [['kid' => 'k1', 'cert' => $cert], ['kid' => 5]]])) === ['k1' => $cert]);
$check('reads a broken certs document as none', AccessToken::parseCerts('{') === []);

echo $failed ? "$failed check(s) failed\n" : "All Access token checks passed\n";
if ($failed) {
  exit(1);
}
