<?php

namespace Drupal\extension_shield_pilot\Plugin\QueueWorker;

use Drupal\Core\Queue\Attribute\QueueWorker;
use Drupal\Core\Queue\QueueWorkerBase;
use Drupal\Core\Queue\SuspendQueueException;
use Drupal\Core\Site\Settings;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use GuzzleHttp\Exception\GuzzleException;

/**
 * Sends committed Guide changes to Next.js.
 */
#[QueueWorker(
  id: 'extension_shield_pilot_publish',
  title: new TranslatableMarkup('Refresh a published Next.js Guide'),
  cron: ['time' => 15],
)]
final class PublishGuide extends QueueWorkerBase {

  public function processItem($data): void {
    $url = Settings::get('extension_shield_pilot_publish_url');
    $secret = Settings::get('extension_shield_pilot_publish_secret');
    if (!$url || !$secret || strlen($secret) < 32) {
      throw new SuspendQueueException('Configure the local Next.js publishing hook first.');
    }

    $body = json_encode($data, JSON_THROW_ON_ERROR);
    $timestamp = (string) \Drupal::time()->getCurrentTime();
    try {
      $response = \Drupal::httpClient()->post($url, [
        'body' => $body,
        'headers' => [
          'Content-Type' => 'application/json',
          'X-Pilot-Timestamp' => $timestamp,
          'X-Pilot-Signature' => hash_hmac('sha256', "$timestamp.$body", $secret),
        ],
        'timeout' => 10,
        'allow_redirects' => FALSE,
        'http_errors' => FALSE,
      ]);
    }
    catch (GuzzleException $exception) {
      throw new SuspendQueueException('Could not reach the local Next.js publishing hook.', 0, $exception);
    }
    if ($response->getStatusCode() !== 204) {
      throw new SuspendQueueException('Local Next.js publishing hook returned HTTP ' . $response->getStatusCode());
    }
  }

}
