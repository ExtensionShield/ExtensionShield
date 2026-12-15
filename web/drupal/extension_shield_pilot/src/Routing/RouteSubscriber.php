<?php

namespace Drupal\extension_shield_pilot\Routing;

use Drupal\Core\Routing\RouteSubscriberBase;
use Symfony\Component\Routing\RouteCollection;

/**
 * Points node/{node} ("View") and node/{node}/latest ("Latest version") at
 * the website, through EditorLinks.
 */
final class RouteSubscriber extends RouteSubscriberBase {

  protected function alterRoutes(RouteCollection $collection): void {
    $collection->get('entity.node.canonical')
      ?->setDefault('_controller', '\Drupal\extension_shield_pilot\Controller\EditorLinks::view');
    $collection->get('entity.node.latest_version')
      ?->setDefault('_controller', '\Drupal\extension_shield_pilot\Controller\EditorLinks::preview');
  }

}
