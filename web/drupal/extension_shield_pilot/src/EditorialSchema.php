<?php

namespace Drupal\extension_shield_pilot;

use Drupal\Core\Entity\Entity\EntityFormDisplay;
use Drupal\editor\Entity\Editor;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\filter\Entity\FilterFormat;
use Drupal\node\Entity\NodeType;
use Drupal\paragraphs\Entity\ParagraphsType;
use Drupal\taxonomy\Entity\Term;
use Drupal\taxonomy\Entity\Vocabulary;
use Drupal\user\Entity\Role;
use Drupal\workflows\Entity\Workflow;

/**
 * Builds the editorial model: content types, fields, the category
 * vocabulary, the approval workflow and the editor roles.
 *
 * Everything is defined once, in EditorialModel, and created here. install()
 * only adds what is missing, so it is safe to run on an existing site.
 */
final class EditorialSchema {

  // Content types, keyed by machine name. "guide" is the Article bundle; its
  // machine name predates the collections and is kept so content keeps its ids.
  private const TYPES = [
    'guide' => ['Article', 'A guide, research article or case study. The collection decides its public path.'],
    'homepage' => ['Homepage', 'The homepage copy. There is one.'],
    'pilot_page' => ['Basic page', 'A standalone page such as Open Source or Contribute. The site decides which paths exist.'],
  ];

  private const STATES = [
    'draft' => ['label' => 'Draft', 'published' => FALSE, 'default_revision' => FALSE, 'weight' => 0],
    'review' => ['label' => 'In review', 'published' => FALSE, 'default_revision' => FALSE, 'weight' => 1],
    'approved' => ['label' => 'Approved', 'published' => FALSE, 'default_revision' => FALSE, 'weight' => 2],
    'published' => ['label' => 'Published', 'published' => TRUE, 'default_revision' => TRUE, 'weight' => 3],
    'withdrawn' => ['label' => 'Withdrawn', 'published' => FALSE, 'default_revision' => TRUE, 'weight' => 4],
  ];

  private const TRANSITIONS = [
    'write_draft' => ['label' => 'Save draft', 'from' => ['draft', 'published', 'withdrawn'], 'to' => 'draft', 'weight' => 0],
    'submit_review' => ['label' => 'Submit for review', 'from' => ['draft'], 'to' => 'review', 'weight' => 1],
    'return_draft' => ['label' => 'Return to draft', 'from' => ['review', 'approved'], 'to' => 'draft', 'weight' => 2],
    'approve' => ['label' => 'Approve', 'from' => ['review'], 'to' => 'approved', 'weight' => 3],
    'publish' => ['label' => 'Publish', 'from' => ['approved'], 'to' => 'published', 'weight' => 4],
    'withdraw' => ['label' => 'Withdraw', 'from' => ['published', 'draft', 'review', 'approved'], 'to' => 'withdrawn', 'weight' => 5],
  ];

  // Each editor role may use only its own step of the workflow.
  private const ROLES = [
    'writer' => ['Writer', ['write_draft', 'submit_review']],
    'reviewer' => ['Reviewer', ['return_draft', 'approve']],
    'publisher' => ['Publisher', ['publish', 'withdraw']],
  ];

  public static function install(): void {
    self::installRichText();
    self::installParagraphs();
    foreach (self::TYPES as $type => [$label, $description]) {
      $nodeType = NodeType::load($type) ?? NodeType::create(['type' => $type, 'new_revision' => TRUE]);
      $nodeType->set('name', $label)->set('description', $description)->save();
    }
    self::installCategories();

    self::addFields('node', 'guide', EditorialModel::ARTICLE, -5);
    self::installCategoryField();
    self::addFields('node', 'guide', EditorialModel::GUIDE, 5);
    self::addFields('node', 'homepage', EditorialModel::HOME, 1);
    self::addFields('node', 'pilot_page', EditorialModel::PAGE, 1);
    foreach (['guide', 'pilot_page'] as $bundle) {
      self::addSourceFields($bundle);
    }

    // Values and targets that grew after the fields were first created.
    FieldStorageConfig::loadByName('node', EditorialModel::field('collection'))
      ->setSetting('allowed_values', EditorialModel::OPTIONS['collection'])
      ->save();
    $blocks = FieldConfig::loadByName('paragraph', 'pilot_section', EditorialModel::field('blocks'));
    $targets = array_map(static fn (string $kind): string => 'pilot_' . $kind, EditorialModel::BLOCKS);
    $blocks->setSetting('handler_settings', ['target_bundles' => array_combine($targets, $targets)])->save();

    self::describeFields();
    self::tidyForms();
    self::installWorkflow();
    self::reconcileRoles();
  }

  /**
   * The one text format editors use for formatted text: links, bold,
   * italic, code and lists, in CKEditor. RichText checks the saved HTML.
   */
  private static function installRichText(): void {
    $format = FilterFormat::load(RichText::FORMAT) ?? FilterFormat::create(['format' => RichText::FORMAT, 'weight' => -10]);
    $format->set('name', 'Formatted text');
    $format->setFilterConfig('filter_html', [
      'status' => TRUE,
      'settings' => ['allowed_html' => RichText::ALLOWED_HTML, 'filter_html_help' => FALSE, 'filter_html_nofollow' => FALSE],
    ]);
    $format->save();

    $editor = Editor::load(RichText::FORMAT) ?? Editor::create(['format' => RichText::FORMAT, 'editor' => 'ckeditor5']);
    $editor->setSettings([
      'toolbar' => ['items' => ['bold', 'italic', 'code', '|', 'link', '|', 'bulletedList', 'numberedList']],
      'plugins' => ['ckeditor5_list' => ['properties' => ['reversed' => FALSE, 'startIndex' => FALSE, 'styles' => FALSE], 'multiBlock' => FALSE]],
    ]);
    $editor->setImageUploadSettings(['status' => FALSE]);
    $editor->save();
  }

  private static function installParagraphs(): void {
    foreach (EditorialModel::PARAGRAPHS as $kind => [$label]) {
      if (!ParagraphsType::load('pilot_' . $kind)) {
        ParagraphsType::create(['id' => 'pilot_' . $kind, 'label' => $label])->save();
      }
    }
    foreach (EditorialModel::PARAGRAPHS as $kind => [, $fields]) {
      self::addFields('paragraph', 'pilot_' . $kind, $fields);
    }
  }

  private static function installCategories(): void {
    if (!Vocabulary::load('article_categories')) {
      Vocabulary::create(['vid' => 'article_categories', 'name' => 'Article categories'])->save();
    }
    if (!FieldStorageConfig::loadByName('taxonomy_term', 'field_pilot_key')) {
      FieldStorageConfig::create([
        'entity_type' => 'taxonomy_term',
        'field_name' => 'field_pilot_key',
        'type' => 'string',
        'settings' => ['max_length' => 100],
      ])->save();
    }
    if (!FieldConfig::loadByName('taxonomy_term', 'article_categories', 'field_pilot_key')) {
      FieldConfig::create([
        'entity_type' => 'taxonomy_term',
        'bundle' => 'article_categories',
        'field_name' => 'field_pilot_key',
        'label' => 'Category slug',
        'required' => TRUE,
      ])->save();
    }
    (EntityFormDisplay::load('taxonomy_term.article_categories.default') ?? EntityFormDisplay::create([
      'targetEntityType' => 'taxonomy_term',
      'bundle' => 'article_categories',
      'mode' => 'default',
      'status' => TRUE,
    ]))->setComponent('field_pilot_key', ['type' => 'string_textfield'])->save();

    $terms = \Drupal::entityTypeManager()->getStorage('taxonomy_term');
    $weight = 0;
    foreach (EditorialModel::CATEGORIES as $key => $label) {
      if (!$terms->loadByProperties(['vid' => 'article_categories', 'field_pilot_key' => $key])) {
        Term::create(['vid' => 'article_categories', 'name' => $label, 'field_pilot_key' => $key, 'weight' => $weight])->save();
      }
      $weight++;
    }
  }

  private static function installCategoryField(): void {
    $name = EditorialModel::field('category');
    if (!FieldStorageConfig::loadByName('node', $name)) {
      FieldStorageConfig::create([
        'entity_type' => 'node',
        'field_name' => $name,
        'type' => 'entity_reference',
        'settings' => ['target_type' => 'taxonomy_term'],
      ])->save();
    }
    if (!FieldConfig::loadByName('node', 'guide', $name)) {
      FieldConfig::create([
        'entity_type' => 'node',
        'bundle' => 'guide',
        'field_name' => $name,
        'label' => 'Category',
        'description' => 'Shown above the headline and on the index pages.',
        'required' => TRUE,
        'settings' => [
          'handler' => 'default:taxonomy_term',
          'handler_settings' => ['target_bundles' => ['article_categories' => 'article_categories']],
        ],
      ])->save();
    }
    EntityFormDisplay::load('node.guide.default')->setComponent($name, ['type' => 'options_select', 'weight' => -1])->save();
  }

  /**
   * Import bookkeeping fields: revisioned with the node, hidden from editors.
   */
  private static function addSourceFields(string $bundle): void {
    foreach (EditorialModel::SOURCE_FIELDS as $suffix => $label) {
      $name = EditorialModel::field($suffix);
      if (!FieldStorageConfig::loadByName('node', $name)) {
        FieldStorageConfig::create(['entity_type' => 'node', 'field_name' => $name, 'type' => 'string'])->save();
      }
      if (!FieldConfig::loadByName('node', $bundle, $name)) {
        FieldConfig::create(['entity_type' => 'node', 'bundle' => $bundle, 'field_name' => $name, 'label' => $label])->save();
      }
    }
  }

  private static function describeFields(): void {
    $descriptions = [
      'guide' => [
        'collection' => 'Guides are served under /guides, research under /research, case studies under /research/case-studies. Fixed after the first save.',
        'slug' => 'Lowercase words separated by hyphens. Fixed after the first save.',
      ],
      'pilot_page' => [
        'page_path' => 'The page\'s address on extensionshield.com, such as /open-source. Fixed after the first save.',
      ],
    ];
    foreach ($descriptions as $bundle => $fields) {
      foreach ($fields as $suffix => $text) {
        FieldConfig::loadByName('node', $bundle, EditorialModel::field($suffix))->setDescription($text)->save();
      }
    }
    FieldConfig::loadByName('node', 'guide', EditorialModel::field('collection'))
      ->setDefaultValue([['value' => 'guide']])
      ->save();
  }

  /**
   * Title first, workflow last, and no fields editors should not touch.
   */
  private static function tidyForms(): void {
    foreach (array_keys(self::TYPES) as $bundle) {
      $form = EntityFormDisplay::load("node.$bundle.default");
      $form->setComponent('title', ['type' => 'string_textfield', 'weight' => -10]);
      foreach (['uid', 'created', 'promote', 'sticky', 'status'] as $name) {
        $form->removeComponent($name);
      }
      foreach (EditorialModel::SOURCE_FIELDS as $suffix => $label) {
        $form->removeComponent(EditorialModel::field($suffix));
      }
      $form->setComponent('moderation_state', ['type' => 'moderation_state_default', 'weight' => 50])->save();
    }
  }

  private static function installWorkflow(): void {
    $workflow = Workflow::load('pilot_editorial') ?? Workflow::create([
      'id' => 'pilot_editorial',
      'type' => 'content_moderation',
      'type_settings' => [
        'states' => self::STATES,
        'transitions' => self::TRANSITIONS,
        'default_moderation_state' => 'draft',
      ],
    ]);
    $workflow->set('label', 'Editorial approval');
    foreach (array_keys(self::TYPES) as $bundle) {
      $workflow->getTypePlugin()->addEntityTypeAndBundle('node', $bundle);
    }
    $workflow->save();
  }

  public static function reconcileRoles(): void {
    $managed = ['read published pilot guides'];
    (Role::load('pilot_reader') ?? Role::create(['id' => 'pilot_reader', 'label' => 'Content reader (website)']))
      ->set('permissions', $managed)->setIsAdmin(FALSE)->save();
    foreach (self::ROLES as $role => [$label, $transitions]) {
      $permissions = ['access content', 'access content overview', 'view latest version', 'use text format ' . RichText::FORMAT];
      foreach (array_keys(self::TYPES) as $bundle) {
        $permissions[] = "view $bundle revisions";
        $permissions[] = $role === 'writer' ? "edit own $bundle content" : "edit any $bundle content";
      }
      if ($role === 'writer') {
        array_push($permissions, 'create guide content', 'create pilot_page content', 'view own unpublished content');
      }
      else {
        $permissions[] = 'view any unpublished content';
      }
      foreach ($transitions as $transition) {
        $permissions[] = "use pilot_editorial transition $transition";
      }
      $entity = Role::load('pilot_' . $role) ?? Role::create(['id' => 'pilot_' . $role, 'label' => $label]);
      $entity->set('permissions', $permissions)->setIsAdmin(FALSE)->save();
      $managed = array_merge($managed, $permissions);
    }
    // These permissions belong to the managed roles, not their base roles.
    foreach (['anonymous', 'authenticated'] as $id) {
      $role = Role::load($id);
      foreach (array_unique($managed) as $permission) {
        $role->revokePermission($permission);
      }
      $role->setIsAdmin(FALSE)->save();
    }
  }

  private static function addFields(string $entity, string $bundle, array $fields, int $weight = 0): void {
    $display = EntityFormDisplay::load("$entity.$bundle.default") ?? EntityFormDisplay::create([
      'targetEntityType' => $entity,
      'bundle' => $bundle,
      'mode' => 'default',
      'status' => TRUE,
    ]);

    foreach ($fields as $definition) {
      [$suffix, $label, $type] = $definition;
      $flags = array_slice($definition, 3);
      $name = EditorialModel::field($suffix);
      $storageType = is_array($type) ? 'entity_reference_revisions' : $type;
      $settings = match ($storageType) {
        'entity_reference_revisions' => ['target_type' => 'paragraph'],
        'list_string' => ['allowed_values' => EditorialModel::OPTIONS[$suffix]],
        'datetime' => ['datetime_type' => 'date'],
        // Private files are served only through the read API, for published
        // or previewed revisions. Drupal itself never serves them to visitors.
        'image' => ['uri_scheme' => 'private'],
        default => [],
      };
      if (!FieldStorageConfig::loadByName($entity, $name)) {
        FieldStorageConfig::create([
          'entity_type' => $entity,
          'field_name' => $name,
          'type' => $storageType,
          'cardinality' => in_array('many', $flags, TRUE) ? -1 : 1,
          'settings' => $settings,
        ])->save();
      }

      if (!FieldConfig::loadByName($entity, $bundle, $name)) {
        $targetBundles = is_array($type) ? array_map(static fn (string $kind): string => 'pilot_' . $kind, $type) : [];
        $fieldSettings = match ($storageType) {
          'entity_reference_revisions' => [
            'handler' => 'default:paragraph',
            'handler_settings' => [
              'target_bundles' => array_combine($targetBundles, $targetBundles),
            ],
          ],
          'integer' => ['min' => 1],
          'text_long' => ['allowed_formats' => [RichText::FORMAT]],
          'image' => [
            'file_directory' => 'pilot',
            'file_extensions' => 'png jpg jpeg webp',
            'max_filesize' => '2 MB',
            'max_resolution' => '2400x2400',
            'alt_field' => TRUE,
            'alt_field_required' => TRUE,
            'title_field' => FALSE,
          ],
          default => [],
        };
        $description = match ($suffix) {
          'anchor' => 'Keep existing anchors stable. Use lowercase words separated by hyphens.',
          'path' => 'Use a site path such as /guides.',
          'link' => 'A site path such as /contribute, or a full https:// address. Leave empty for a card without a link.',
          'page_intro' => 'One or more short paragraphs under the headline.',
          'hero_note' => 'Read to screen readers with the homepage illustration. Say that it uses an example extension.',
          'headline' => 'Read by search engines and screen readers. The first picture takes its place on the screen.',
          'steps' => $entity === 'node' ? 'Exactly three, each with a title. The third one shows our logo.' : '',
          'store_rating' => 'As the Chrome Web Store shows it, such as 4.3. Update it with the number of ratings.',
          'reviews' => 'Copied word for word from the Chrome Web Store. Shorten only at the end of a sentence.',
          'rich' => 'Links may go to a site path such as /contribute, a full https:// address, or a mailto: address.',
          'image' => 'Shown beside the headline. Describe the picture in the alternative text.',
          default => '',
        };
        FieldConfig::create([
          'entity_type' => $entity,
          'bundle' => $bundle,
          'field_name' => $name,
          'label' => $label,
          'description' => $description,
          'required' => in_array('required', $flags, TRUE),
          'settings' => $fieldSettings,
        ])->save();
      }

      $widget = match ($storageType) {
        'entity_reference_revisions' => 'paragraphs',
        'list_string' => 'options_select',
        'string_long' => 'string_textarea',
        'integer' => 'number',
        'boolean' => 'boolean_checkbox',
        'datetime' => 'datetime_default',
        'text_long' => 'text_textarea',
        'image' => 'image_image',
        default => 'string_textfield',
      };
      $widgetSettings = match ($storageType) {
        'entity_reference_revisions' => [
          'edit_mode' => 'closed',
          'add_mode' => 'dropdown',
          'closed_mode' => 'summary',
          'default_paragraph_type' => $suffix === 'blocks' ? 'pilot_p' : (in_array('required', $flags, TRUE) ? '' : '_none'),
        ],
        'string_long' => ['rows' => $suffix === 'code' ? 12 : 3],
        'text_long' => ['rows' => 5],
        'image' => ['preview_image_style' => 'thumbnail', 'progress_indicator' => 'throbber'],
        default => [],
      };
      $display->setComponent($name, ['type' => $widget, 'weight' => $weight++, 'settings' => $widgetSettings]);
    }
    $display->save();
  }

}
