"""Chat model clients.

The provider is read from the environment on every call: LLM_PROVIDER, else
the first entry of LLM_FALLBACK_CHAIN, else watsonx. Each provider's client
takes its own settings, built by _get_base_llm_settings from one shared set
of model parameters (max_tokens, temperature, ...).

A client is only built for a caller that holds a permit (permit.py).
"""

import os
from typing import Any, Dict, Optional

from dotenv import load_dotenv

from extension_shield.llm.clients.permit import require_permit
from extension_shield.llm.clients.provider_type import LLMProviderType

load_dotenv()

GROQ_BASE_URL = "https://api.groq.com/openai/v1"


def _get_current_provider() -> LLMProviderType:
    for value in (os.getenv("LLM_PROVIDER"), (os.getenv("LLM_FALLBACK_CHAIN") or "").split(",")[0].strip()):
        if value:
            try:
                return LLMProviderType(value.lower())
            except ValueError:
                continue
    return LLMProviderType.WATSONX


def _ollama(model: str, params: Dict) -> Dict:
    settings = {
        "model": model,
        "num_predict": params.get("max_tokens", 1024),
        "temperature": params.get("temperature", 0.05),
    }
    if os.getenv("OLLAMA_BASE_URL"):
        settings["base_url"] = os.getenv("OLLAMA_BASE_URL")
    return settings


def _sampling(params: Dict, max_tokens_key: str, stop_key: str) -> Dict:
    """watsonx and RITS share defaults: 100 tokens, temperature 0.9, no penalty, top-k 50."""
    return {
        max_tokens_key: params.get("max_tokens", 100),
        "temperature": params.get("temperature", 0.9),
        "repetition_penalty": params.get("repetition_penalty", 1.0),
        "top_k": params.get("top_k", 50),
        "top_p": params.get("top_p", 1.0),
        stop_key: params.get("stop_sequences", []),
    }


def _watsonx(model: str, params: Dict) -> Dict:
    sampling = _sampling(params, "max_new_tokens", "stop_sequences")
    sampling = {
        "max_new_tokens": sampling["max_new_tokens"],
        "decoding_method": params.get("decoding_method", "greedy"),
        **{key: value for key, value in sampling.items() if key != "max_new_tokens"},
    }
    return {
        "url": os.getenv("WATSONX_API_ENDPOINT"),
        "project_id": os.getenv("WATSONX_PROJECT_ID"),
        "apikey": os.getenv("WATSONX_API_KEY"),
        "model_id": model,
        "params": sampling,
    }


def _rits(model: str, params: Dict) -> Dict:
    return {
        "base_url": f"{os.getenv('RITS_API_BASE_URL')}/v1",
        "model": model,
        "api_key": os.getenv("RITS_API_KEY"),
        "extra_body": _sampling(params, "max_tokens", "stop"),
    }


def _openai(model: str, params: Dict) -> Dict:
    key = os.getenv("OPENAI_API_KEY")
    if not key:
        raise ValueError(
            "OPENAI_API_KEY environment variable is not set. "
            "Please set it in your .env file or environment variables."
        )
    # Both legacy "sk-" keys and project "sk-proj-" keys start with "sk-".
    if not key.startswith("sk-"):
        raise ValueError(
            "Invalid OpenAI API key format. OpenAI API keys should start with 'sk-' "
            "or 'sk-proj-'. "
            "Please check your API key at https://platform.openai.com/api-keys"
        )
    return {"model": model, "api_key": key, **_chat_limits(params)}


def _groq(model: str, params: Dict) -> Dict:
    key = os.getenv("GROQ_API_KEY")
    if not key:
        raise ValueError(
            "GROQ_API_KEY environment variable is not set. "
            "Please set it in your .env file. Get a free API key from https://console.groq.com/keys"
        )
    return {"model": model, "api_key": key, "base_url": GROQ_BASE_URL, **_chat_limits(params)}


def _chat_limits(params: Dict) -> Dict:
    return {"max_tokens": params.get("max_tokens", 4096), "temperature": params.get("temperature", 0.7)}


_SETTINGS = {
    LLMProviderType.OLLAMA: _ollama,
    LLMProviderType.WATSONX: _watsonx,
    LLMProviderType.RITS: _rits,
    LLMProviderType.OPENAI: _openai,
    LLMProviderType.GROQ: _groq,
}


def _get_base_llm_settings(
    model_name: str, model_parameters: Optional[Dict], provider: Optional[LLMProviderType] = None
) -> Dict:
    """Keyword arguments for the provider's client class."""
    provider = provider if provider is not None else _get_current_provider()
    build = _SETTINGS.get(provider)
    if build is None:
        raise ValueError(f"Incorrect LLM provider: {provider}")
    return build(model_name, model_parameters or {})


def _client_class(provider: LLMProviderType):
    # Imported on use: each provider's package is optional.
    if provider == LLMProviderType.OLLAMA:
        from langchain_ollama import ChatOllama  # pylint: disable=import-outside-toplevel

        return ChatOllama
    if provider == LLMProviderType.WATSONX:
        from langchain_ibm import ChatWatsonx  # pylint: disable=import-outside-toplevel

        return ChatWatsonx
    if provider in (LLMProviderType.RITS, LLMProviderType.OPENAI, LLMProviderType.GROQ):
        # RITS and Groq speak the OpenAI API.
        from langchain_openai import ChatOpenAI  # pylint: disable=import-outside-toplevel

        return ChatOpenAI
    raise ValueError(f"Unsupported LLM provider: {provider}")


def get_chat_llm_client(
    model_name: str = "meta-llama/llama-3-3-70b-instruct",
    model_parameters: Optional[Dict] = None,
    provider_override: Optional[LLMProviderType] = None,
) -> Any:
    """A chat model client for the configured (or given) provider. Needs a permit."""
    require_permit()
    provider = provider_override if provider_override is not None else _get_current_provider()
    client = _client_class(provider)
    return client(**_get_base_llm_settings(model_name, model_parameters, provider=provider))
