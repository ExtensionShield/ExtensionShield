<?php

/**
 * @file
 * Settings for the hosted editorial Drupal. Everything comes from the
 * environment; nothing secret is in the image. Required:
 *
 * - DRUPAL_DB_HOST, DRUPAL_DB_NAME, DRUPAL_DB_USER, DRUPAL_DB_PASSWORD
 *   (DRUPAL_DB_PORT defaults to 3306): MariaDB.
 * - DRUPAL_HASH_SALT: at least 32 random characters.
 * - DRUPAL_TRUSTED_HOSTS: comma-separated host names this site answers on.
 *
 * The module's settings (docs/drupal.md, "The hosted Drupal"):
 * EXTENSION_SHIELD_READER_PASSWORD, EXTENSION_SHIELD_PUBLISH_SECRET,
 * EXTENSION_SHIELD_PUBLISH_URL, EXTENSION_SHIELD_SITE_URL,
 * EXTENSION_SHIELD_PREVIEW_URL, EXTENSION_SHIELD_PREVIEW_SECRET.
 *
 * Hosted, also EXTENSION_SHIELD_ACCESS_TEAM (the Cloudflare Access team
 * domain) and EXTENSION_SHIELD_ACCESS_AUD (the application's AUD tag): every
 * request must then carry a valid Access token (AccessGate).
 */

$env = static function (string $name, ?string $default = NULL): ?string {
  $value = getenv($name);
  return $value === FALSE || trim($value) === '' ? $default : trim($value);
};
$required = static function (string $name) use ($env): string {
  $value = $env($name);
  if ($value === NULL) {
    throw new RuntimeException("$name is not set.");
  }
  return $value;
};

$databases['default']['default'] = [
  'driver' => 'mysql',
  'namespace' => 'Drupal\\mysql\\Driver\\Database\\mysql',
  'autoload' => 'core/modules/mysql/src/Driver/Database/mysql/',
  'host' => $required('DRUPAL_DB_HOST'),
  'port' => $env('DRUPAL_DB_PORT', '3306'),
  'database' => $required('DRUPAL_DB_NAME'),
  'username' => $required('DRUPAL_DB_USER'),
  'password' => $required('DRUPAL_DB_PASSWORD'),
  'prefix' => '',
  'collation' => 'utf8mb4_general_ci',
  'init_commands' => ['isolation_level' => 'SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED'],
];

$settings['hash_salt'] = $required('DRUPAL_HASH_SALT');
if (strlen($settings['hash_salt']) < 32) {
  throw new RuntimeException('DRUPAL_HASH_SALT must be at least 32 characters.');
}

$settings['trusted_host_patterns'] = array_map(
  static fn (string $host): string => '^' . preg_quote(trim($host)) . '$',
  array_filter(explode(',', $required('DRUPAL_TRUSTED_HOSTS')), static fn (string $h): bool => trim($h) !== ''),
);

// The site is reached only through its host's proxy (and Cloudflare in
// front of that), so the immediate peer is trusted, for the client address
// and scheme only.
if (PHP_SAPI !== 'cli' && isset($_SERVER['REMOTE_ADDR'])) {
  $settings['reverse_proxy'] = TRUE;
  $settings['reverse_proxy_addresses'] = [$_SERVER['REMOTE_ADDR']];
  $settings['reverse_proxy_trusted_headers'] = \Symfony\Component\HttpFoundation\Request::HEADER_X_FORWARDED_FOR
    | \Symfony\Component\HttpFoundation\Request::HEADER_X_FORWARDED_PROTO;
}
// Behind shared proxies the client address is not a reliable key, so failed
// sign-ins are limited per account.
$config['user.flood']['uid_only'] = TRUE;

$settings['file_public_path'] = 'sites/default/files';
$settings['file_private_path'] = '/data/private';
$settings['file_temp_path'] = '/tmp';
$settings['config_sync_directory'] = '/opt/drupal/config/sync';

$settings['update_free_access'] = FALSE;
$settings['allow_authorize_operations'] = FALSE;
$settings['file_scan_ignore_directories'] = ['node_modules', 'bower_components'];
$settings['entity_update_batch_size'] = 50;
$config['system.logging']['error_level'] = 'hide';

$settings['extension_shield_pilot_reader_password'] = $env('EXTENSION_SHIELD_READER_PASSWORD');
$settings['extension_shield_pilot_publish_secret'] = $env('EXTENSION_SHIELD_PUBLISH_SECRET');
$settings['extension_shield_pilot_publish_url'] = $env('EXTENSION_SHIELD_PUBLISH_URL');
$settings['extension_shield_pilot_site_url'] = $env('EXTENSION_SHIELD_SITE_URL');
$settings['extension_shield_pilot_preview_url'] = $env('EXTENSION_SHIELD_PREVIEW_URL');
$settings['extension_shield_pilot_preview_secret'] = $env('EXTENSION_SHIELD_PREVIEW_SECRET');
$settings['extension_shield_pilot_access_team'] = $env('EXTENSION_SHIELD_ACCESS_TEAM');
$settings['extension_shield_pilot_access_aud'] = $env('EXTENSION_SHIELD_ACCESS_AUD');
