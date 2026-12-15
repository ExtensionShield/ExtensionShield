<?php

namespace Drupal\extension_shield_pilot\Theme;

use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Theme\ThemeNegotiatorInterface;

/**
 * Draws every Drupal page in Claro except the sign-in screens.
 *
 * Drupal here is only the editors' back office. Visitors see the Next.js
 * site, so Drupal's own front-end pages (a user's profile, a node's View
 * tab) get the admin look instead of an unstyled page.
 */
final class StudioThemeNegotiator implements ThemeNegotiatorInterface {

  private const SIGN_IN_ROUTES = [
    'user.login',
    'user.pass',
    'user.reset',
    'user.reset.form',
    'user.reset.login',
  ];

  public function applies(RouteMatchInterface $route_match): bool {
    $route = $route_match->getRouteName();
    return $route !== NULL && !in_array($route, self::SIGN_IN_ROUTES, TRUE);
  }

  public function determineActiveTheme(RouteMatchInterface $route_match): ?string {
    return 'claro';
  }

}
