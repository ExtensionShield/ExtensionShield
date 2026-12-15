<?php

namespace Drupal\extension_shield_pilot\Plugin\Validation\Constraint;

use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\Validation\Attribute\Constraint;
use Symfony\Component\Validator\Constraint as SymfonyConstraint;

/**
 * Validates the editorial fields before sending a revision for review.
 */
#[Constraint(
  id: 'ExtensionShieldEditorial',
  label: new TranslatableMarkup('ExtensionShield editorial content'),
  type: 'entity:node',
)]
final class EditorialContent extends SymfonyConstraint {

  public string $invalid = '@field: @reason';

}
