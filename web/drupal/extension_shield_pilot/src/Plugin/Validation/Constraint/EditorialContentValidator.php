<?php

namespace Drupal\extension_shield_pilot\Plugin\Validation\Constraint;

use Drupal\extension_shield_pilot\EditorialModel;
use Drupal\extension_shield_pilot\RetiredScoreCopy;
use Drupal\node\NodeInterface;
use Symfony\Component\Validator\Constraint;
use Symfony\Component\Validator\ConstraintValidator;

/**
 * Checks the Drupal fields and the rules shared with the Next.js contract.
 */
final class EditorialContentValidator extends ConstraintValidator {

  public function validate(mixed $value, Constraint $constraint): void {
    foreach (self::issues($value) as [$field, $label, $reason]) {
      $this->context->buildViolation($constraint->invalid)
        ->atPath($field)
        ->setParameters(['@field' => $label, '@reason' => $reason])
        ->addViolation();
    }
  }

  public static function issues(NodeInterface $node): iterable {
    $bundle = $node->bundle();
    if (!in_array($bundle, ['guide', 'homepage', 'pilot_page'], TRUE)) {
      return;
    }

    if (trim($node->label() ?? '') === '') {
      yield ['title', 'Headline', 'Enter a title.'];
    }
    // Formatted text is checked first: reading the fields expects it valid.
    $rich = iterator_to_array(EditorialModel::richTextIssues($node), FALSE);
    foreach ($rich as [$field, $reason]) {
      yield [str_starts_with($field, 'field_pilot_rich') ? 'field_pilot_sections' : $field, 'Formatted text', $reason];
    }
    if ($rich) {
      return;
    }
    if (in_array($node->get('moderation_state')->value, ['review', 'approved', 'published'], TRUE)) {
      $copy = match ($bundle) {
        'homepage' => EditorialModel::read($node, EditorialModel::HOME),
        'pilot_page' => EditorialModel::page($node),
        'guide' => EditorialModel::editorial($node),
      };
      if (($wording = RetiredScoreCopy::match(['title' => $node->label()] + $copy)) !== NULL) {
        yield ['title', 'Public copy', "Replace the retired wording \"$wording\" before sending this revision on."];
      }
    }
    if ($bundle === 'homepage') {
      if ($node->isNew() && \Drupal::entityTypeManager()->getStorage('node')->getQuery()
        ->accessCheck(FALSE)->condition('type', 'homepage')->count()->execute()) {
        yield ['title', 'Homepage', 'Edit the existing Homepage entry.'];
      }
      $home = EditorialModel::read($node, EditorialModel::HOME);
      yield from self::validateFields($home, EditorialModel::HOME);
      yield from self::homepageIssues($home);
      return;
    }

    if ($bundle === 'pilot_page') {
      $page = EditorialModel::page($node);
      yield from self::validateFields($page, EditorialModel::PAGE);
      if (isset($page['path']) && !EditorialModel::isBasicPagePath($page['path'])) {
        yield [EditorialModel::field('page_path'), 'Public path', 'Use an approved Basic page path, such as /open-source/programs.'];
      }
      yield from self::duplicateAnchors((array) ($page['sections'] ?? []), 'Page sections');
      return;
    }

    if (trim($node->get('field_pilot_summary')->value ?? '') === '') {
      yield ['field_pilot_summary', 'Summary', 'Enter a summary.'];
    }
    if (!array_key_exists(EditorialModel::collection($node), EditorialModel::COLLECTIONS)) {
      yield [EditorialModel::field('collection'), 'Collection', 'Choose Guide, Research or Case study.'];
    }
    if (EditorialModel::category($node) === NULL) {
      yield [EditorialModel::field('category'), 'Category', 'Choose a category.'];
    }
    $guide = EditorialModel::guide($node);
    yield from self::validateFields($guide, EditorialModel::GUIDE);
    yield from self::duplicateAnchors((array) ($guide['sections'] ?? []), 'Guide sections');
  }

  /**
   * What the homepage's design needs. Keep in step with parseHomepageContent.
   */
  private static function homepageIssues(array $home): iterable {
    $steps = $home['steps'];
    if (count($steps) !== 3 || count(array_filter($steps, static fn (array $step): bool => trim($step['title'] ?? '') !== '')) !== 3) {
      yield [EditorialModel::field('steps'), 'How we improve', 'Add exactly three steps, each with a title.'];
    }
    if (isset($home['rating']) && !preg_match('/^(?:[1-4](?:\.\d)?|5(?:\.0)?)$/D', $home['rating'])) {
      yield [EditorialModel::field('store_rating'), 'Chrome Web Store rating', 'Enter a number from 1 to 5, such as 4.3.'];
    }
    foreach ($home['reviews'] as $review) {
      if (($review['stars'] ?? 0) > 5) {
        yield [EditorialModel::field('reviews'), 'Store reviews', 'A review has 1 to 5 stars.'];
      }
    }
  }

  private static function duplicateAnchors(array $sections, string $label): iterable {
    $anchors = [];
    foreach ($sections as $section) {
      $anchor = $section['id'] ?? '';
      if (isset($anchors[$anchor])) {
        yield ['field_pilot_sections', $label, "Section anchor '$anchor' is used twice."];
      }
      $anchors[$anchor] = TRUE;
    }
  }

  private static function validateFields(array $data, array $fields, string $parent = '', string $path = ''): iterable {
    foreach ($fields as $key => $definition) {
      [$suffix, $label, $type] = $definition;
      $flags = array_slice($definition, 3);
      $many = in_array('many', $flags, TRUE);
      $required = in_array('required', $flags, TRUE);
      $field = $path ?: EditorialModel::field($suffix);
      $label = $parent . $label;
      $value = $data[$key] ?? NULL;
      $values = $many ? $value ?? [] : ($value === NULL ? [] : [$value]);

      if (!is_array($values) || ($required && !$values)) {
        yield [$field, $label, 'Add a value.'];
        continue;
      }
      foreach (array_values($values) as $index => $item) {
        $itemLabel = $label . ($many ? ' #' . ($index + 1) : '');
        if ($type === 'image') {
          if (trim((string) ($item['alt'] ?? '')) === '') {
            yield [$field, $itemLabel, 'Describe the image in the alternative text.'];
          }
          continue;
        }
        if ($type === 'text_long') {
          continue;
        }
        if (!is_array($type)) {
          if ($error = self::scalarError($item, $type, $flags, $suffix)) {
            yield [$field, $itemLabel, $error];
          }
          continue;
        }

        $kind = count($type) === 1 ? $type[0] : ($item['type'] ?? '');
        if (!is_array($item) || !in_array($kind, $type, TRUE)) {
          yield [$field, $itemLabel, 'Choose an allowed block type.'];
          continue;
        }
        if ($kind === 'table') {
          $columns = count((array) ($item['columns'] ?? []));
          foreach ((array) ($item['rows'] ?? []) as $row) {
            if (!is_array($row) || count($row) !== $columns) {
              yield [$field, $itemLabel, 'Each row must have one cell for every column.'];
              break;
            }
          }
        }
        $child = $kind === 'row' ? ['cells' => $item] : $item;
        yield from self::validateFields($child, EditorialModel::PARAGRAPHS[$kind][1], $itemLabel . ' › ', $field);
      }
    }
  }

  private static function scalarError(mixed $value, string $type, array $flags, string $suffix): ?string {
    if ($type === 'integer') {
      return is_int($value) && $value > 0 ? NULL : 'Enter a positive whole number.';
    }
    if ($type === 'boolean') {
      return is_bool($value) ? NULL : 'Choose whether to number the list.';
    }
    if (!is_string($value) || trim($value) === '') {
      return 'Enter text.';
    }
    if ($type === 'datetime' && !preg_match('/^\d{4}-\d{2}-\d{2}$/D', $value)) {
      return 'Enter a date.';
    }
    if ($type === 'list_string' && !array_key_exists($value, EditorialModel::OPTIONS[$suffix] ?? [])) {
      return 'Choose one of the available styles.';
    }
    if (in_array('slug', $flags, TRUE) && !preg_match('/^[a-z0-9]+(?:-[a-z0-9]+)*$/D', $value)) {
      return 'Use lowercase words separated by hyphens.';
    }
    if (in_array('http', $flags, TRUE) &&
        (!filter_var($value, FILTER_VALIDATE_URL) || !in_array(parse_url($value, PHP_URL_SCHEME), ['http', 'https'], TRUE))) {
      return 'Enter a full HTTP or HTTPS URL.';
    }
    if (in_array('link', $flags, TRUE) && !str_starts_with($value, '/')) {
      return filter_var($value, FILTER_VALIDATE_URL) && parse_url($value, PHP_URL_SCHEME) === 'https'
        ? NULL : 'Enter a site path beginning with / or a full https:// address.';
    }
    if ((in_array('path', $flags, TRUE) || in_array('link', $flags, TRUE)) &&
        (!str_starts_with($value, '/') || str_starts_with($value, '//') ||
        str_contains($value, '\\') || preg_match('/[\t\r\n]/', $value))) {
      return 'Enter a same-site path beginning with one slash.';
    }
    return NULL;
  }

}
