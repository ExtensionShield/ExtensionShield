<?php

/**
 * @file
 * Checks the formatted-text rules (RichText), that the node validator
 * refuses unsafe text, and who can reach private header images. Leaves the
 * site as it was.
 *
 *   ddev drush php:script pilot/check-editorial.php
 */

use Drupal\extension_shield_pilot\Controller\PublishedGuides;
use Drupal\extension_shield_pilot\EditorialModel;
use Drupal\extension_shield_pilot\Plugin\Validation\Constraint\EditorialContentValidator;
use Drupal\extension_shield_pilot\RetiredScoreCopy;
use Drupal\extension_shield_pilot\RichText;
use Drupal\file\Entity\File;
use Drupal\user\Entity\User;
use Drupal\user\Entity\Role;
use Symfony\Component\HttpFoundation\Request;
use Drupal\node\Entity\Node;
use Drupal\paragraphs\Entity\Paragraph;

$failed = 0;
$check = static function (string $name, bool $ok) use (&$failed): void {
  echo ($ok ? 'PASS ' : 'FAIL ') . $name . "\n";
  $failed += $ok ? 0 : 1;
};

$good = '<p>Read <a href="/contribute">how to help</a>, mail <a href="mailto:privacy@extensionshield.com">us</a> or see <a href="https://github.com/ExtensionShield">GitHub</a>. <strong>Bold</strong> <em>it</em> <code>npm test</code><br>next</p><ul><li>one</li></ul><ol><li><strong>two</strong></li></ol>';
$check('allowed markup is accepted', RichText::error($good) === NULL);
$check('nodes round-trip to the same HTML', RichText::toHtml(RichText::toNodes($good)) === $good);

$attacks = [
  'javascript: link' => '<p><a href="javascript:alert(1)">x</a></p>',
  'mixed-case javascript: link' => '<p><a href="JaVaScRiPt:alert(1)">x</a></p>',
  'entity-encoded javascript: link' => '<p><a href="&#106;avascript:alert(1)">x</a></p>',
  'data: link' => '<p><a href="data:text/html,&lt;script&gt;alert(1)&lt;/script&gt;">x</a></p>',
  'protocol-relative link' => '<p><a href="//evil.example">x</a></p>',
  'script element' => '<p>x</p><script>alert(1)</script>',
  'inline script' => '<p>x<script>alert(1)</script></p>',
  'event handler' => '<p onclick="alert(1)">x</p>',
  'link event handler' => '<p><a href="/about" onmouseover="alert(1)">x</a></p>',
  'image with onerror' => '<p><img src="x" onerror="alert(1)"></p>',
  'iframe' => '<iframe src="https://evil.example"></iframe>',
  'style attribute' => '<p style="background:url(javascript:alert(1))">x</p>',
  'svg' => '<p><svg onload="alert(1)"></svg></p>',
  'comment' => '<p>x<!-- y --></p>',
  'bare text without a paragraph' => 'plain text',
  'heading' => '<h2>x</h2>',
  'empty paragraph' => '<p></p>',
  'nested blocks in a list' => '<ul><li><p>x</p></li></ul>',
];
foreach ($attacks as $name => $html) {
  $check("rejects $name", RichText::error($html) !== NULL);
}
$check('serializing escapes text', RichText::toHtml([['tag' => 'p', 'children' => ['<script>alert(1)</script>']]]) === '<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>');
try {
  RichText::toHtml([['tag' => 'p', 'children' => [['tag' => 'a', 'href' => 'javascript:alert(1)', 'children' => ['x']]]]]);
  $check('an import cannot write a javascript: link', FALSE);
}
catch (\InvalidArgumentException) {
  $check('an import cannot write a javascript: link', TRUE);
}

// The node validator refuses unsafe formatted text (nothing is saved).
$rich = Paragraph::create(['type' => 'pilot_rich', 'field_pilot_rich' => ['value' => $attacks['javascript: link'], 'format' => RichText::FORMAT]]);
$section = Paragraph::create(['type' => 'pilot_section', 'field_pilot_heading' => 'H', 'field_pilot_anchor' => 'h', 'field_pilot_blocks' => [$rich]]);
$node = Node::create(['type' => 'pilot_page', 'title' => 'Check', 'field_pilot_sections' => [$section]]);
$messages = array_map(static fn ($v): string => strip_tags((string) $v->getMessage()), iterator_to_array($node->validate()));
$check('a page with a javascript: link fails validation', (bool) array_filter($messages, static fn (string $m): bool => str_contains($m, 'Links must be')));

$copy = Node::create(['type' => 'guide', 'title' => 'An old security score']);
foreach (['draft', 'review', 'approved', 'published'] as $state) {
  $copy->set('moderation_state', $state);
  $issues = iterator_to_array(EditorialContentValidator::issues($copy), FALSE);
  $blocked = (bool) array_filter($issues, static fn (array $issue): bool => $issue[1] === 'Public copy');
  $check("$state: retired score wording is gated on public workflow transitions", $blocked === ($state !== 'draft'));
}
$formatted = RichText::toNodes('<p>A <strong>risk</strong> score was here.</p>');
$check('the copy check sees words split by formatting', RetiredScoreCopy::match($formatted) === 'risk score');
$check('the copy check accepts verdict wording', RetiredScoreCopy::match('Verdict: Needs review') === NULL);

$pagePath = EditorialModel::field('page_path');
foreach (['/about' => TRUE, '/unregistered-example' => FALSE, '/careers/apply' => FALSE] as $path => $allowed) {
  $basic = Node::create(['type' => 'pilot_page', 'title' => 'Path check', $pagePath => $path]);
  $issues = iterator_to_array(EditorialContentValidator::issues($basic), FALSE);
  $blocked = (bool) array_filter($issues, static fn (array $issue): bool => $issue[0] === $pagePath && $issue[1] === 'Public path');
  $check("$path: Basic page path allowlist", $blocked === !$allowed);
}

// Header images are private: only the read API hands them out, and only for
// a published page (or a valid preview token, not tested here).
$controller = PublishedGuides::create(\Drupal::getContainer());
$anonymous = User::getAnonymousUser();
$reader = user_load_by_name('pilot_reader');
$writer = user_load_by_name('pilot_writer');
$reviewer = user_load_by_name('pilot_reviewer');
$publisher = user_load_by_name('pilot_publisher');
$publicRead = 'read published pilot guides';
$approve = 'use pilot_editorial transition approve';
$publish = 'use pilot_editorial transition publish';
$withdraw = 'use pilot_editorial transition withdraw';
$submit = 'use pilot_editorial transition submit_review';
$check('anonymous users cannot read Drupal content or use the read API',
  !$anonymous->hasPermission('access content') && !$anonymous->hasPermission($publicRead));
$check('the reader role has only the read API permission', Role::load('pilot_reader')->getPermissions() === [$publicRead] &&
  $reader->hasPermission($publicRead) && !$reader->hasPermission('access content') && !$reader->hasPermission($publish));
$check('writers can submit their own copy and cannot approve or publish',
  $writer->hasPermission($submit) && !$writer->hasPermission('edit any guide content') &&
  !$writer->hasPermission($approve) && !$writer->hasPermission($publish));
$check('reviewers can approve and cannot publish or use the read API',
  $reviewer->hasPermission($approve) && !$reviewer->hasPermission($publish) && !$reviewer->hasPermission($publicRead));
$check('publishers can publish and withdraw and cannot submit or approve',
  $publisher->hasPermission($publish) && $publisher->hasPermission($withdraw) &&
  !$publisher->hasPermission($approve) && !$publisher->hasPermission($submit));
$check('no managed editorial role has administrator access', !array_filter(
  Role::loadMultiple(['pilot_reader', 'pilot_writer', 'pilot_reviewer', 'pilot_publisher']),
  static fn (Role $role): bool => $role->isAdmin(),
));
$images = \Drupal::entityTypeManager()->getStorage('node')->getQuery()->accessCheck(FALSE)
  ->condition('type', 'pilot_page')->condition('status', 1)->exists(EditorialModel::field('image'))->execute();
foreach (\Drupal::entityTypeManager()->getStorage('node')->loadMultiple($images) as $page) {
  $file = $page->get(EditorialModel::field('image'))->entity;
  $label = $page->label();
  $check("$label: header image is private", str_starts_with($file->getFileUri(), 'private://'));
  $check("$label: read API serves the published image", $controller->media(new Request(), $file->uuid(), $file->getFilename())->getStatusCode() === 200);
  $check("$label: visitors cannot download it from Drupal", !$file->access('download', $anonymous));
  $check("$label: the website's reader cannot download it from Drupal", !$file->access('download', $reader));
  $check("$label: an editor can", $file->access('download', $writer));
}
$check('found a published page with a header image', (bool) $images);
\Drupal::service('file_system')->copy(__DIR__ . '/media/stanzin-norzang.webp', 'private://pilot/unused-check.webp');
$unused = File::create(['uri' => 'private://pilot/unused-check.webp', 'filename' => 'unused-check.webp']);
$unused->setPermanent();
$unused->save();
try {
  $check('read API refuses an image no published page uses', $controller->media(new Request(), $unused->uuid(), 'unused-check.webp')->getStatusCode() === 404);
}
finally {
  $unused->delete();
}

echo $failed ? "$failed check(s) failed\n" : "All editorial checks passed\n";
if ($failed) {
  exit(1);
}
