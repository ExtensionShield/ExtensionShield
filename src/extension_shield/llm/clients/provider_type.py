"""Model providers ExtensionShield can call."""

from enum import Enum


class LLMProviderType(Enum):
    OLLAMA = "ollama"
    WATSONX = "watsonx"
    RITS = "rits"
    OPENAI = "openai"
    GROQ = "groq"
