<?php

namespace Drupal\extension_shield_pilot\Drush\Commands;

use Drupal\extension_shield_pilot\PublishEvents;
use Drush\Attributes as CLI;
use Drush\Commands\DrushCommands;

/**
 * Recovery for lost publish events. Needs shell access to the Drupal server.
 */
final class PublishCommands extends DrushCommands {

  /**
   * Queues a refresh of every published and withdrawn page.
   */
  #[CLI\Command(name: 'extension-shield:revalidate-all', aliases: ['es-revalidate-all'])]
  #[CLI\Usage(name: 'drush extension-shield:revalidate-all && drush queue:run extension_shield_pilot_publish', description: 'Queue every page, then deliver now instead of at the next cron run.')]
  public function revalidateAll(): void {
    $this->logger()->success(dt('Queued @count refresh events.', ['@count' => PublishEvents::enqueueAll()]));
  }

}
