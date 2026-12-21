"""Prompt templates, one YAML file per task in this folder."""

import logging
from pathlib import Path
from typing import Any, Dict

import yaml
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

PROMPTS_DIR = Path(__file__).parent


def get_prompts(prompt_file: str) -> Dict[str, Any]:
    """The templates in ``<prompt_file>.yaml`` (the suffix is optional); {} if it cannot be read."""
    name = prompt_file if prompt_file.endswith(".yaml") else f"{prompt_file}.yaml"
    path = PROMPTS_DIR / name
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError) as exc:
        logger.warning("Could not load the prompts: %s", describe(exc))
        return {}
