<?php

/**
 * @file
 * Creates the local editorial users and the Homepage entry. Articles and
 * Basic pages come from import.php.
 */

use Drupal\Core\Site\Settings;
use Drupal\extension_shield_pilot\HomepageCopy;
use Drupal\user\Entity\User;

$readerPassword = Settings::get('extension_shield_pilot_reader_password');
if (!$readerPassword) {
  throw new LogicException('Set extension_shield_pilot_reader_password in local Drupal settings.');
}

$accounts = [];
foreach (['writer', 'reviewer', 'publisher', 'reader'] as $role) {
  $name = "pilot_$role";
  $accounts[$role] = user_load_by_name($name);
  if (!$accounts[$role]) {
    $accounts[$role] = User::create([
      'name' => $name,
      'pass' => $role === 'reader' ? $readerPassword : bin2hex(random_bytes(24)),
      'status' => 1,
      'roles' => [$name],
    ]);
    $accounts[$role]->save();
  }
}

$home = json_decode(file_get_contents(__DIR__ . '/homepage.json'), TRUE, 64, JSON_THROW_ON_ERROR);
echo HomepageCopy::apply($home, (int) $accounts['writer']->id()) . "\n";
