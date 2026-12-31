"""Optional add-ons: packages installed beside this one that take part in a scan.

None are needed, and none are loaded unless ``SCAN_ADDONS`` names their modules,
separated by commas. A module has one function::

    start(app, get_db, require_admin) -> object or None

and the object it returns has two::

    before_scan(pipeline, extension_id) -> anything
    after_scan(kept, state) -> None

``kept`` is what ``before_scan`` returned, ``state`` what the scan ended with. What
an add-on raises is logged, and the scan goes on.
"""

import importlib
import logging
import os
from typing import Any, List, Optional, Tuple

from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

Started = List[Tuple[Any, Any]]


class Addons:
    """The add-ons that started."""

    def __init__(self, loaded: List[Any]):
        self.loaded = loaded

    def before_scan(self, pipeline: Any, extension_id: str) -> Started:
        """Tell each add-on that a scan is about to run."""
        started = []
        for addon in self.loaded:
            try:
                started.append((addon, addon.before_scan(pipeline, extension_id)))
            except Exception as exc:
                logger.warning("[ADDONS] one failed before a scan: %s", describe(exc))
        return started

    def after_scan(self, started: Started, state: Any) -> None:
        """Tell each add-on that was told of the scan that it has ended."""
        for addon, kept in started:
            try:
                addon.after_scan(kept, state)
            except Exception as exc:
                logger.warning("[ADDONS] one failed after a scan: %s", describe(exc))


def load(app: Any, get_db: Any, require_admin: Any, names: Optional[str] = None) -> Addons:
    """Start the add-ons the setting names. One that cannot start is left out."""
    names = os.environ.get("SCAN_ADDONS", "") if names is None else names
    loaded = []
    for name in filter(None, map(str.strip, names.split(","))):
        try:
            addon = importlib.import_module(name).start(app, get_db, require_admin)
            if addon is not None:
                loaded.append(addon)
        except Exception as exc:
            logger.error("[ADDONS] one could not start: %s", describe(exc))
    return Addons(loaded)
