"""Analyzers: each reads an unpacked extension and returns a JSON-ready dict."""

from abc import ABC, abstractmethod
from typing import Dict, Optional


class BaseAnalyzer(ABC):
    """An analyzer has a name and one ``analyze`` call; None means it had nothing to say."""

    def __init__(self, name: str):
        self.name = name

    @abstractmethod
    def analyze(
        self, extension_dir: str, manifest: Optional[Dict] = None, metadata: Optional[Dict] = None
    ) -> Optional[Dict]:
        """Analyze the extension unpacked at ``extension_dir``."""

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(name='{self.name}')"
