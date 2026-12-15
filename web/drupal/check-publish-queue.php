<?php

/**
 * @file
 * Checks publish delivery: the signed request, retry with backoff, refusals
 * dropped without blocking the queue, giving up after MAX_ATTEMPTS, and the
 * revalidate-all recovery. Next.js is replaced by a mock HTTP client, so
 * nothing is sent. Needs an empty publish queue; leaves it empty.
 *
 *   ddev drush php:script pilot/check-publish-queue.php
 */

use Drupal\Core\Queue\DelayedRequeueException;
use Drupal\Core\Site\Settings;
use Drupal\extension_shield_pilot\PublishEvents;
use Drupal\node\Entity\Node;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;

$failed = 0;
$check = static function (string $name, bool $ok) use (&$failed): void {
  echo ($ok ? 'PASS ' : 'FAIL ') . $name . "\n";
  $failed += $ok ? 0 : 1;
};

$queue = \Drupal::queue(PublishEvents::QUEUE);
if ($queue->numberOfItems() > 0) {
  throw new \RuntimeException('The publish queue is not empty. Run it first: drush queue:run ' . PublishEvents::QUEUE);
}

$sent = [];
$useResponses = static function (array $responses) use (&$sent): void {
  $stack = HandlerStack::create(new MockHandler($responses));
  $stack->push(Middleware::history($sent));
  \Drupal::getContainer()->set('http_client', new Client(['handler' => $stack]));
};
$worker = \Drupal::service('plugin.manager.queue_worker')->createInstance(PublishEvents::QUEUE);
$drain = static function () use ($queue): array {
  $items = [];
  while ($item = $queue->claimItem()) {
    $items[] = $item->data;
    $queue->deleteItem($item);
  }
  return $items;
};
$event = ['action' => 'publish', 'collection' => 'guides', 'slug' => 'manifest-v3-extension-security'];
$now = \Drupal::time()->getCurrentTime();

// Delivered: one signed request with exactly the event as its body.
$useResponses([new Response(204)]);
$worker->processItem(['event' => $event, 'attempt' => 0, 'not_before' => 0]);
$request = $sent[0]['request'] ?? NULL;
$body = $request ? (string) $request->getBody() : '';
$signature = $request ? $request->getHeaderLine('X-Pilot-Signature') : '';
$expected = hash_hmac('sha256', $request?->getHeaderLine('X-Pilot-Timestamp') . ".$body", Settings::get('extension_shield_pilot_publish_secret'));
$check('a delivered event is sent once', count($sent) === 1);
$check('the body is the bare event (contract unchanged)', $body === json_encode($event));
$check('the request is signed with the publish secret', hash_equals($expected, $signature));
$check('a delivered event is not queued again', $drain() === []);

// Items queued before this change are the bare event.
$sent = [];
$useResponses([new Response(204)]);
$worker->processItem($event);
$check('an old bare item is still delivered', count($sent) === 1 && (string) $sent[0]['request']->getBody() === json_encode($event));

// Failures that may pass: retried later with backoff.
foreach (['HTTP 503' => new Response(503), 'HTTP 429' => new Response(429), 'no response' => new ConnectException('down', new Request('POST', 'http://x'))] as $name => $answer) {
  $useResponses([$answer]);
  $worker->processItem(['event' => $event, 'attempt' => 2, 'not_before' => 0]);
  $items = $drain();
  $check("$name: queued again as attempt 3", count($items) === 1 && $items[0]['event'] === $event && $items[0]['attempt'] === 3);
  $check("$name: held back 4 minutes", isset($items[0]) && abs($items[0]['not_before'] - ($now + 240)) <= 5);
}
$check('backoff grows and stops at an hour', PublishEvents::backoff(1) === 60 && PublishEvents::backoff(4) === 480 && PublishEvents::backoff(12) === 3600);

// Refusals: dropped, so they never block later events.
foreach ([400, 401, 404] as $status) {
  $useResponses([new Response($status)]);
  $worker->processItem(['event' => $event, 'attempt' => 0, 'not_before' => 0]);
  $check("HTTP $status is dropped, not retried", $drain() === []);
}

// Last attempt: given up and logged.
$useResponses([new Response(502)]);
$worker->processItem(['event' => $event, 'attempt' => PublishEvents::MAX_ATTEMPTS - 1, 'not_before' => 0]);
$check('the last failed attempt is not queued again', $drain() === []);

// A held-back retry is not sent early.
$sent = [];
$useResponses([new Response(204)]);
try {
  $worker->processItem(['event' => $event, 'attempt' => 1, 'not_before' => $now + 120]);
  $delayed = FALSE;
}
catch (DelayedRequeueException $exception) {
  $delayed = $exception->getDelay() > 100 && $exception->getDelay() <= 120;
}
$check('a retry before its time is delayed, not sent', $delayed && $sent === []);

// Recovery: one event per published or withdrawn entry.
$expectedCount = 0;
foreach (Node::loadMultiple(\Drupal::entityQuery('node')->accessCheck(FALSE)->condition('type', ['guide', 'homepage', 'pilot_page'], 'IN')->execute()) as $node) {
  $expectedCount += PublishEvents::forNode($node) ? 1 : 0;
}
$count = PublishEvents::enqueueAll();
$items = $drain();
$check("revalidate-all queues every published or withdrawn entry ($count)", $count > 0 && $count === $expectedCount && count($items) === $count);
$check('revalidate-all events are valid events', $items !== [] && !array_filter($items, static fn ($i) => !in_array($i['event']['action'] ?? '', ['publish', 'withdraw'], TRUE)));

if ($failed) {
  throw new \RuntimeException("$failed publish-queue check(s) failed");
}
echo "All publish-queue checks passed\n";
