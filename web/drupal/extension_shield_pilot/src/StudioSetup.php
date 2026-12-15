<?php

namespace Drupal\extension_shield_pilot;

use Drupal\user\Entity\Role;

/**
 * Sets up the editors' side of the local Drupal site.
 *
 * Claro is the admin theme, the toolbar gives editors a menu, and the
 * ExtensionShield Studio theme draws the sign-in screens. The studio theme
 * lives in web/drupal/extensionshield_studio and must be copied to
 * themes/custom before this runs.
 */
final class StudioSetup {

  public const THEME = 'extensionshield_studio';

  /**
   * Installs the themes and toolbar and lets editors use them.
   *
   * Returns a short note for drush.
   */
  public static function install(): string {
    \Drupal::service('module_installer')->install(['toolbar']);
    $themes = \Drupal::service('theme_installer');
    $themes->install(['claro']);
    $config = \Drupal::configFactory()->getEditable('system.theme')->set('admin', 'claro');

    $note = 'Claro is the admin theme and the toolbar is on.';
    $available = \Drupal::service('extension.list.theme')->reset()->getList();
    if (isset($available[self::THEME])) {
      $themes->install([self::THEME]);
      $config->set('default', self::THEME);
      $note .= ' The ExtensionShield Studio theme draws the sign-in screens.';
    }
    else {
      $note .= ' Copy web/drupal/' . self::THEME . ' to themes/custom and run this again for the branded sign-in screens.';
    }
    $config->save();

    // Accounts are made by an administrator only.
    \Drupal::configFactory()->getEditable('user.settings')->set('register', 'admin_only')->save();

    foreach (['writer', 'reviewer', 'publisher'] as $role) {
      Role::load('pilot_' . $role)
        ?->grantPermission('access toolbar')
        ->grantPermission('view the administration theme')
        ->save();
    }
    return $note;
  }

}
