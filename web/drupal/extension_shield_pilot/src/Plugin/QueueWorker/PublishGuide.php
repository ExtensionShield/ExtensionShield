<?php

namespace Drupal\extension_shield_pilot\Plugin\QueueWorker;

use Drupal\Core\Queue\Attribute\QueueWorker;
use Drupal\Core\Queue\DelayedRequeueException;
use Drupal\Core\Queue\QueueWorkerBase;
use Drupal\Core\Queue\SuspendQueueException;
use Drupal\Core\Site\Settings;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\extension_shield_pilot\PublishEvents;
use GuzzleHttp\Exception\GuzzleException;

/**
 * Sends committed editorial changes to Next.js.
 *
 * A failure that may pass (Next.js unreachable, 408, 429 or 5xx) is queued
 * again with a growing delay, up to PublishEvents::MAX_ATTEMPTS. A refusal
 * (any other status) is logged and dropped, so one bad event never holds up
 * the rest. `drush extension-shield:revalidate-all` re-sends everything.
 */
#[QueueWorker(
  id: 'extension_shield_pilot_publish',
  title: new TranslatableMarkup('Refresh a published Next.js page'),
  cron: ['time' => 15],
)]
final class PublishGuide extends QueueWorkerBase {

  public function processItem($data): void {
    // Items queued before retries were added are the bare event.
    $event = $data['event'] ?? $data;
    $attempt = (int) ($data['attempt'] ?? 0);
    $now = \Drupal::time()->getCurrentTime();
    if (($data['not_before'] ?? 0) > $now) {
      throw new DelayedRequeueException($data['not_before'] - $now);
    }

    $url = Settings::get('extension_shield_pilot_publish_url');
    $secret = Settings::get('extension_shield_pilot_publish_secret');
    if (!$url || !$secret || strlen($secret) < 32) {
      throw new SuspendQueueException('Configure the Next.js publishing hook first.');
    }

    $body = json_encode($event, JSON_THROW_ON_ERROR);
    $timestamp = (string) $now;
    try {
      $status = \Drupal::httpClient()->post($url, [
        'body' => $body,
        'headers' => [
          'Content-Type' => 'application/json',
          'X-Pilot-Timestamp' => $timestamp,
          'X-Pilot-Signature' => hash_hmac('sha256', "$timestamp.$body", $secret),
        ],
        'timeout' => 12,
        'allow_redirects' => FALSE,
        'http_errors' => FALSE,
      ])->getStatusCode();
    }
    catch (GuzzleException) {
      $status = 0;
    }

    $logger = \Drupal::logger('extension_shield_pilot');
    $context = ['@event' => $body, '@status' => $status ?: 'no response', '@attempt' => $attempt + 1];
    if ($status === 204) {
      if ($attempt > 0) {
        $logger->info('Delivered @event on attempt @attempt.', $context);
      }
      return;
    }
    if ($status !== 0 && $status !== 408 && $status !== 429 && $status < 500) {
      $logger->error('Next.js refused @event (HTTP @status). Not retried.', $context);
      return;
    }
    if ($attempt + 1 >= PublishEvents::MAX_ATTEMPTS) {
      $logger->error('Gave up on @event after @attempt attempts (last: @status). Run drush extension-shield:revalidate-all once Next.js is back.', $context);
      return;
    }
    $delay = PublishEvents::backoff($attempt + 1);
    PublishEvents::enqueue($event, $attempt + 1, $now + $delay);
    $logger->warning('Could not deliver @event (@status), attempt @attempt. Retrying in @delay seconds.', $context + ['@delay' => $delay]);
  }

}
