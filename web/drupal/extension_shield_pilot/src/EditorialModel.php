<?php

namespace Drupal\extension_shield_pilot;

use Drupal\Core\Entity\ContentEntityInterface;
use Drupal\image\Plugin\Field\FieldType\ImageItem;
use Drupal\node\NodeInterface;
use Drupal\paragraphs\Entity\Paragraph;

/**
 * Maps revisioned editor fields to the public content contract.
 */
final class EditorialModel {

  const BLOCKS = ['p', 'rich', 'h3', 'list', 'code', 'callout', 'table', 'stat', 'steps', 'cards'];

  // Each field defines its storage suffix, label, type, and optional settings.
  const PARAGRAPHS = [
    'section' => ['Section', [
      'heading' => ['heading', 'Heading', 'string', 'required'],
      'id' => ['anchor', 'Section anchor', 'string', 'required', 'slug'],
      'blocks' => ['blocks', 'Content blocks', self::BLOCKS, 'many'],
    ]],
    'p' => ['Text', [
      'text' => ['text', 'Text', 'string_long', 'required'],
    ]],
    'rich' => ['Formatted text', [
      'content' => ['rich', 'Text', 'text_long', 'required'],
    ]],
    'h3' => ['Subheading', [
      'text' => ['heading', 'Subheading', 'string', 'required'],
    ]],
    'list' => ['List', [
      'ordered' => ['ordered', 'Number the list', 'boolean'],
      'items' => ['list_items', 'List items', 'string_long', 'required', 'many'],
    ]],
    'code' => ['Code example', [
      'language' => ['language', 'Language', 'string'],
      'code' => ['code', 'Code', 'string_long', 'required'],
      'caption' => ['caption', 'Caption', 'string_long'],
    ]],
    'callout' => ['Callout', [
      'variant' => ['variant', 'Callout style', 'list_string', 'required'],
      'title' => ['label', 'Title', 'string'],
      'text' => ['text', 'Text', 'string_long', 'required'],
    ]],
    'table' => ['Table', [
      'caption' => ['caption', 'Caption', 'string_long'],
      'columns' => ['columns', 'Column headings', 'string', 'required', 'many'],
      'rows' => ['rows', 'Rows', ['row'], 'required', 'many'],
    ]],
    'row' => ['Table row', [
      'cells' => ['cells', 'Cells', 'string_long', 'required', 'many'],
    ]],
    'stat' => ['Statistics', [
      'items' => ['stats', 'Statistics', ['stat_item'], 'required', 'many'],
    ]],
    'stat_item' => ['Statistic', [
      'value' => ['value', 'Value', 'string', 'required'],
      'label' => ['label', 'Label', 'string', 'required'],
    ]],
    'steps' => ['Steps', [
      'items' => ['steps', 'Steps', ['step'], 'required', 'many'],
    ]],
    'step' => ['Step', [
      'title' => ['label', 'Title', 'string'],
      'text' => ['text', 'Text', 'string_long', 'required'],
    ]],
    'cards' => ['Cards', [
      'items' => ['cards', 'Cards', ['card'], 'required', 'many'],
    ]],
    'card' => ['Card', [
      'title' => ['label', 'Title', 'string', 'required'],
      'text' => ['text', 'Text', 'string_long', 'required'],
      'href' => ['link', 'Link', 'string', 'link'],
      'tag' => ['tag', 'Tag', 'string'],
      'chips' => ['chips', 'Chips', 'string', 'many'],
      'points' => ['list_items', 'Points', 'string_long', 'many'],
    ]],
    'author' => ['Author', [
      'name' => ['label', 'Name', 'string', 'required'],
      'jobTitle' => ['job', 'Job title', 'string'],
      'url' => ['url', 'Profile URL', 'string', 'http'],
      'sameAs' => ['same_as', 'Other profile URLs', 'string', 'many', 'http'],
    ]],
    'source' => ['Citation', [
      'title' => ['label', 'Title', 'string', 'required'],
      'publisher' => ['publisher', 'Publisher', 'string'],
      'url' => ['url', 'Source URL', 'string', 'http'],
      'date' => ['source_date', 'Source date', 'string'],
    ]],
    'faq' => ['Question and answer', [
      'q' => ['question', 'Question', 'string', 'required'],
      'a' => ['text', 'Answer', 'string_long', 'required'],
    ]],
    'link' => ['Site link', [
      'label' => ['label', 'Link label', 'string', 'required'],
      'href' => ['path', 'Site path', 'string', 'required', 'path'],
    ]],
    'intro' => ['Section opening', [
      'label' => ['label', 'Small label', 'string', 'required'],
      'heading' => ['heading', 'Heading', 'string', 'required'],
      'text' => ['text', 'Text', 'string_long'],
    ]],
    'review' => ['Store review', [
      'name' => ['label', 'First name and initial', 'string', 'required'],
      'date' => ['review_date', 'Date', 'datetime', 'required'],
      'stars' => ['stars', 'Stars (1 to 5)', 'integer', 'required'],
      'text' => ['text', 'Review, word for word', 'string_long', 'required'],
    ]],
  ];

  const GUIDE = [
    'datePublished' => ['published_date', 'Published date', 'datetime', 'required'],
    'dateModified' => ['modified_date', 'Last updated date', 'datetime', 'required'],
    'readingTimeMinutes' => ['reading_time', 'Reading time (minutes)', 'integer'],
    'author' => ['author', 'Author', ['author']],
    'keyFindings' => ['findings', 'Key findings', 'string_long', 'many'],
    'sections' => ['sections', 'Guide sections', ['section'], 'required', 'many'],
    'sources' => ['sources', 'Citations', ['source'], 'many'],
    'faq' => ['faq', 'Frequently asked questions', ['faq'], 'many'],
    'internalLinks' => ['related', 'Related pages', ['link'], 'many'],
  ];

  // The homepage's text, from top to bottom. The order of the sections, their
  // pictures and their buttons are part of the site.
  const HOME = [
    'searchTitle' => ['search_title', 'Search title', 'string', 'required'],
    'description' => ['summary', 'Search description', 'string_long', 'required'],
    'headline' => ['headline', 'Headline', 'string', 'required'],
    'heroNote' => ['hero_note', 'Illustration note', 'string', 'required'],
    'beta' => ['beta', 'Line under the first picture', 'string', 'required'],
    'betaLink' => ['beta_link', 'Link after that line', ['link'], 'required'],
    'manager' => ['manager', 'Extension manager', ['intro'], 'required'],
    'managerSource' => ['manager_source', 'Proof for the extension manager text', ['source'], 'required'],
    'verdicts' => ['verdicts', 'Verdicts', ['intro'], 'required'],
    'openSource' => ['open_source', 'Open source', ['intro'], 'required'],
    'steps' => ['steps', 'How we improve (three steps)', ['step'], 'required', 'many'],
    'reviewsIntro' => ['reviews_intro', 'Reviews', ['intro'], 'required'],
    'rating' => ['store_rating', 'Chrome Web Store rating', 'string', 'required'],
    'ratings' => ['store_ratings', 'Number of ratings', 'integer', 'required'],
    'reviews' => ['reviews', 'Store reviews', ['review'], 'required', 'many'],
    'questions' => ['questions', 'Questions', ['intro'], 'required'],
    'faq' => ['faq', 'Frequently asked questions', ['faq'], 'many'],
    'featuredHeading' => ['featured_head', 'Learn more heading', 'string', 'required'],
    'featured' => ['featured', 'Learn more links', ['link'], 'required', 'many'],
  ];

  // Homepage fields of earlier versions, removed by
  // extension_shield_pilot_post_update_retire_homepage_fields().
  const RETIRED_HOME = [
    'eyebrow', 'headline_end', 'intro', 'scan_label', 'method_label', 'demo_head', 'evidence', 'demo_caption',
    'scan_input', 'scan_hint', 'hero_steps', 'checks_head', 'checks_intro', 'checks', 'sections',
  ];

  // Article identity. The bundle's machine name is "guide"; the collection
  // decides the public path. Slug and collection are fixed after the first save.
  const ARTICLE = [
    'slug' => ['slug', 'Public slug', 'string', 'required', 'slug'],
    'searchTitle' => ['search_title', 'Search title', 'string'],
    'description' => ['summary', 'Summary', 'string_long', 'required'],
    'collection' => ['collection', 'Collection', 'list_string', 'required'],
  ];

  // Public path for each collection. Keep in step with COLLECTIONS in the
  // Next.js content contract.
  const COLLECTIONS = ['guide' => 'guides', 'research' => 'research', 'case-study' => 'research/case-studies'];

  // The read API addresses a collection by one segment (COLLECTION_API in Next.js).
  const API_SEGMENTS = ['guide' => 'guides', 'research' => 'research', 'case-study' => 'case-studies'];

  // Basic page: an Open Source page, a program page, and later other
  // standalone pages. The path is fixed after the first save; Next.js only
  // serves paths it has a route for.
  const PAGE = [
    'path' => ['page_path', 'Public path', 'string', 'required', 'path'],
    'searchTitle' => ['search_title', 'Search title', 'string'],
    'description' => ['summary', 'Search description', 'string_long', 'required'],
    'eyebrow' => ['eyebrow', 'Intro label', 'string'],
    'intro' => ['page_intro', 'Intro paragraphs', 'string_long', 'required', 'many'],
    'image' => ['image', 'Header image', 'image'],
    'dateModified' => ['modified_date', 'Last updated date', 'datetime', 'required'],
    'sections' => ['sections', 'Page sections', ['section'], 'required', 'many'],
    'internalLinks' => ['related', 'Related pages', ['link'], 'many'],
  ];

  // Category vocabulary terms, keyed by their stable slug.
  const CATEGORIES = [
    'security' => 'Security',
    'enterprise' => 'Enterprise',
    'developer' => 'Developer',
    'technical' => 'Technical',
    'research' => 'Research',
    'affiliate-practices' => 'Affiliate Practices',
    'ad-injection' => 'Ad Injection',
  ];

  // Import bookkeeping. Hidden from the edit form; revisioned with the node,
  // so an editor's later revision is detected by its content hash.
  const SOURCE_FIELDS = ['source_id' => 'Import source', 'source_hash' => 'Import source hash', 'import_hash' => 'Imported content hash'];

  // Allowed values for list fields, keyed by storage suffix.
  const OPTIONS = [
    'variant' => ['note' => 'Note', 'warning' => 'Caution', 'key' => 'Key finding'],
    'collection' => ['guide' => 'Guide', 'research' => 'Research', 'case-study' => 'Case study'],
  ];

  public static function field(string $suffix): string {
    return 'field_pilot_' . $suffix;
  }

  /**
   * The Article's collection.
   */
  public static function collection(NodeInterface $node): string {
    return $node->get(self::field('collection'))->value;
  }

  public static function path(NodeInterface $node): string {
    return '/' . self::COLLECTIONS[self::collection($node)] . '/' . $node->get('field_pilot_slug')->value;
  }

  public static function category(NodeInterface $node): ?string {
    return $node->get(self::field('category'))->entity?->label();
  }

  /**
   * Everything an editor can change that reaches the public payload, in a
   * stable order. Used to tell an imported revision from an edited one.
   */
  public static function editorial(NodeInterface $node): array {
    $searchTitle = $node->get(self::field('search_title'))->value;
    return [
      'title' => $node->label(),
      // Only when set, so adding the field left earlier import hashes valid.
      ...($searchTitle !== NULL ? ['searchTitle' => $searchTitle] : []),
      'description' => $node->get('field_pilot_summary')->value,
      'collection' => self::collection($node),
      'category' => $node->get(self::field('category'))->entity?->get('field_pilot_key')->value,
    ] + array_intersect_key(self::guide($node), self::GUIDE);
  }

  public static function editorialHash(NodeInterface $node): string {
    $data = $node->bundle() === 'pilot_page' ? ['title' => $node->label()] + self::page($node) : self::editorial($node);
    return hash('sha256', json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
  }

  /**
   * A basic page's public fields.
   */
  public static function page(NodeInterface $node): array {
    return self::read($node, self::PAGE);
  }

  public static function isBasicPagePath(string $path): bool {
    static $paths;
    $paths ??= json_decode(file_get_contents(__DIR__ . '/../basic-page-paths.json'), TRUE, 32, JSON_THROW_ON_ERROR);
    return in_array($path, $paths, TRUE);
  }

  public static function guide(NodeInterface $node): array {
    return self::read($node, self::GUIDE);
  }

  public static function read(ContentEntityInterface $entity, array $fields): array {
    $data = [];
    foreach ($fields as $key => $definition) {
      [$suffix, , $type] = $definition;
      $flags = array_slice($definition, 3);
      $field = $entity->get(self::field($suffix));
      if (is_array($type)) {
        $values = array_map(self::readParagraph(...), $field->referencedEntities());
      }
      elseif ($type === 'text_long') {
        $values = array_map(RichText::toNodes(...), array_column($field->getValue(), 'value'));
      }
      elseif ($type === 'image') {
        $values = array_map(self::readImage(...), array_filter(iterator_to_array($field), static fn ($item): bool => $item->entity !== NULL));
      }
      else {
        $values = array_column($field->getValue(), 'value');
        if ($type === 'integer' || $type === 'boolean') {
          $values = array_map($type === 'integer' ? intval(...) : boolval(...), $values);
        }
      }

      if (in_array('many', $flags, TRUE)) {
        $data[$key] = array_values($values);
      }
      elseif ($values !== []) {
        $data[$key] = reset($values);
      }
    }
    return $data;
  }

  /**
   * A header image: served by the website from /_web/media, through the read
   * API, so the file path and Drupal's host stay private.
   */
  private static function readImage(ImageItem $item): array {
    $file = $item->entity;
    return [
      'src' => '/_web/media/' . $file->uuid() . '/' . rawurlencode($file->getFilename()),
      'alt' => (string) $item->alt,
      'width' => (int) $item->width,
      'height' => (int) $item->height,
    ];
  }

  /**
   * Fields whose stored formatted text breaks the RichText rules, as
   * [field name, reason]. Checked before read(), which expects valid text.
   */
  public static function richTextIssues(ContentEntityInterface $entity): iterable {
    foreach ($entity->getFields() as $name => $field) {
      $type = $field->getFieldDefinition()->getType();
      if ($type === 'text_long' && str_starts_with($name, 'field_pilot_')) {
        foreach ($field->getValue() as $item) {
          if ($item['format'] !== RichText::FORMAT) {
            yield [$name, 'Use the Formatted text format.'];
          }
          elseif ($error = RichText::error((string) $item['value'])) {
            yield [$name, $error];
          }
        }
      }
      elseif ($type === 'entity_reference_revisions') {
        foreach ($field->referencedEntities() as $child) {
          yield from self::richTextIssues($child);
        }
      }
    }
  }

  private static function readParagraph(Paragraph $paragraph): array {
    $kind = substr($paragraph->bundle(), strlen('pilot_'));
    $data = self::read($paragraph, self::PARAGRAPHS[$kind][1]);
    if ($kind === 'row') {
      return $data['cells'];
    }
    if ($kind === 'card') {
      // Optional card fields are left out when empty, as in the contract.
      $data = array_filter($data, static fn ($value): bool => $value !== []);
    }
    if (in_array($kind, self::BLOCKS, TRUE)) {
      $data['type'] = $kind;
    }
    return $data;
  }

  /**
   * Sets fields from contract data. $file resolves an image's src to a
   * managed file id; only the importer writes images.
   */
  public static function write(ContentEntityInterface $entity, array $fields, array $data, ?\Closure $file = NULL): void {
    foreach ($fields as $key => $definition) {
      [$suffix, , $type] = $definition;
      $flags = array_slice($definition, 3);
      if (!array_key_exists($key, $data)) {
        continue;
      }
      $values = in_array('many', $flags, TRUE) ? $data[$key] : [$data[$key]];
      if (is_array($type)) {
        $values = array_map(static function (array $value) use ($type, $file): array {
          $kind = count($type) === 1 ? $type[0] : $value['type'];
          $paragraph = Paragraph::create(['type' => 'pilot_' . $kind]);
          self::write($paragraph, self::PARAGRAPHS[$kind][1], $kind === 'row' ? ['cells' => $value] : $value, $file);
          return ['entity' => $paragraph];
        }, $values);
      }
      elseif ($type === 'text_long') {
        $values = array_map(static fn (array $nodes): array => ['value' => RichText::toHtml($nodes), 'format' => RichText::FORMAT], $values);
      }
      elseif ($type === 'image') {
        $file ?? throw new \LogicException('Images need a file resolver.');
        $values = array_map(static fn (array $image): array => [
          'target_id' => $file($image['src']),
          'alt' => $image['alt'],
          'width' => $image['width'],
          'height' => $image['height'],
        ], $values);
      }
      $entity->set(self::field($suffix), $values);
    }
  }

}
