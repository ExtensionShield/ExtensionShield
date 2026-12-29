<?php

/**
 * @file
 * Fills homepage fields that are still empty with the approved copy in
 * homepage.json beside this script. Run it once after an update adds fields:
 *
 *   drush php:script pilot/homepage.php
 *
 * It changes no other page and overwrites nothing.
 */

use Drupal\extension_shield_pilot\HomepageCopy;

$account = user_load_by_name('content_import') ?: throw new LogicException('Run bootstrap.php first.');
$home = json_decode(file_get_contents(__DIR__ . '/homepage.json'), TRUE, 64, JSON_THROW_ON_ERROR);
echo HomepageCopy::apply($home, (int) $account->id()) . "\n";
