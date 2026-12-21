"""LLM fallback client module for multi-provider support with automatic failover."""

import os
import logging
import threading
from typing import Dict, Optional, Any, List
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import BaseMessage

from extension_shield.llm.clients.permit import require_permit
from extension_shield.llm.clients.provider_type import LLMProviderType
from extension_shield.llm.clients import get_chat_llm_client

logger = logging.getLogger(__name__)


class LLMFallbackError(Exception):
    """Exception raised when all LLM providers fail."""

    def __init__(self, errors: Dict[str, str]):
        self.errors = errors
        error_summary = "; ".join([f"{provider}: {error}" for provider, error in errors.items()])
        super().__init__(f"All LLM providers failed: {error_summary}")


def _parse_fallback_chain() -> List[LLMProviderType]:
    """Parse LLM_FALLBACK_CHAIN environment variable.

    Returns:
        List of provider types in fallback order.
    """
    fallback_chain = os.getenv("LLM_FALLBACK_CHAIN", "").strip()
    primary_provider = os.getenv("LLM_PROVIDER_PRIMARY") or os.getenv("LLM_PROVIDER")

    # If LLM_FALLBACK_CHAIN is set, use it
    if fallback_chain:
        providers = []
        for provider_str in fallback_chain.split(","):
            provider_str = provider_str.strip().lower()
            try:
                providers.append(LLMProviderType(provider_str))
            except ValueError:
                logger.warning("LLM_FALLBACK_CHAIN names a provider that is not known; it is skipped")
        if providers:
            return providers

    # If LLM_PROVIDER is set, use it as single provider
    if primary_provider:
        try:
            return [LLMProviderType(primary_provider.lower())]
        except ValueError:
            logger.warning("LLM_PROVIDER names no known provider; using the default")

    # Default to groq (free tier), then watsonx, then openai
    return [LLMProviderType.GROQ, LLMProviderType.WATSONX, LLMProviderType.OPENAI]


def _invoke_with_timeout(
    llm: BaseChatModel, messages: List[BaseMessage], timeout_seconds: int, **kwargs
) -> Any:
    """Invoke LLM with timeout using threading.

    Args:
        llm: The LLM client to invoke.
        messages: Messages to send to the LLM.
        timeout_seconds: Maximum time to wait for response.
        **kwargs: Additional arguments for invoke.

    Returns:
        The LLM response.

    Raises:
        TimeoutError: If the invocation exceeds timeout_seconds.
    """
    result = [None]
    exception = [None]

    def target():
        try:
            result[0] = llm.invoke(messages, **kwargs)
        except Exception as e:
            exception[0] = e

    thread = threading.Thread(target=target)
    thread.daemon = True
    thread.start()
    thread.join(timeout=timeout_seconds)

    if thread.is_alive():
        # Thread is still running, timeout occurred
        raise TimeoutError(f"LLM invocation timed out after {timeout_seconds} seconds")

    if exception[0]:
        raise exception[0]

    return result[0]


def _is_retryable_error(error: Exception) -> bool:
    """Check if an error is retryable (network, auth, 5xx, timeout).

    Args:
        error: The exception to check.

    Returns:
        True if the error is retryable, False otherwise.
    """
    error_str = str(error).lower()
    error_type = type(error).__name__.lower()

    # Network errors
    if any(keyword in error_str for keyword in ["connection", "network", "timeout", "refused", "unreachable"]):
        return True

    # Timeout errors
    if "timeout" in error_type or isinstance(error, TimeoutError):
        return True

    # HTTP errors (5xx, 401, 403)
    if any(code in error_str for code in ["500", "501", "502", "503", "504", "401", "403"]):
        return True

    # Auth errors
    if any(keyword in error_str for keyword in ["authentication", "unauthorized", "forbidden", "api key", "invalid key"]):
        return True

    return False


def _get_provider_model_name(provider: LLMProviderType, model_name: str) -> str:
    """Get provider-specific model name.
    
    Args:
        provider: The LLM provider type.
        model_name: The requested model name.
        
    Returns:
        Provider-specific model name.
    """
    # Model name mappings per provider
    provider_models = {
        LLMProviderType.GROQ: {
            # Map common model names to Groq equivalents (see https://console.groq.com/docs/models)
            "gpt-4o": "llama-3.3-70b-versatile",  # Groq production 70B
            "gpt-4o-mini": "llama-3.1-8b-instant",
            "meta-llama/llama-3-3-70b-instruct": "llama-3.1-8b-instant",  # Fast, free tier
            "meta-llama/llama-3-1-70b": "llama-3.1-8b-instant",
            "llama-3.1-70b-versatile": "llama-3.1-8b-instant",  # Decommissioned -> instant
            "rits/openai/gpt-oss-20b": "llama-3.1-8b-instant",
            "rits/openai/gpt-oss-120b": "llama-3.1-8b-instant",
            # Default Groq models
            "llama-3.1-8b-instant": "llama-3.1-8b-instant",
            "mixtral-8x7b-32768": "mixtral-8x7b-32768",
        },
        LLMProviderType.WATSONX: {
            # WatsonX uses full model paths
            "llama-3.1-8b-instant": "meta-llama/llama-3-3-70b-instruct",
            "mixtral-8x7b-32768": "meta-llama/llama-3-3-70b-instruct",
        },
        LLMProviderType.OPENAI: {
            # OpenAI models
            "llama-3.1-8b-instant": "gpt-4o-mini",
            "meta-llama/llama-3-3-70b-instruct": "gpt-4o-mini",
        },
    }
    
    # Check if we have a mapping for this provider and model
    if provider in provider_models:
        if model_name in provider_models[provider]:
            return provider_models[provider][model_name]
    
    # Default: return model name as-is (may fail, but let provider handle it)
    return model_name


def invoke_with_fallback(
    messages: List[BaseMessage],
    model_name: str,
    model_parameters: Optional[Dict] = None,
    **kwargs,
) -> Any:
    """Invoke LLM with automatic fallback across multiple providers.

    Args:
        messages: Messages to send to the LLM.
        model_name: The name of the model to use.
        model_parameters: Optional model parameters.
        **kwargs: Additional arguments for invoke.

    Returns:
        The LLM response from the first successful provider.

    Raises:
        ModelCallNotPermitted: If the caller holds no permit. No provider is tried.
        LLMFallbackError: If all providers fail.
    """
    require_permit()
    fallback_chain = _parse_fallback_chain()
    timeout_seconds = int(os.getenv("LLM_TIMEOUT_SECONDS", "25"))
    max_retries = int(os.getenv("LLM_MAX_RETRIES_PER_PROVIDER", "1"))

    if not fallback_chain:
        raise ValueError("No LLM providers configured in fallback chain")

    errors: Dict[str, str] = {}

    for provider in fallback_chain:
        provider_name = provider.value
        logger.info("Attempting LLM invocation with provider %s", provider_name)

        for attempt in range(max_retries + 1):
            try:
                # Get provider-specific model name
                provider_model_name = _get_provider_model_name(provider, model_name)
                
                # Get client for this provider
                llm = get_chat_llm_client(
                    model_name=provider_model_name,
                    model_parameters=model_parameters,
                    provider_override=provider,
                )

                # Invoke with timeout (filter out max_retries from kwargs as it's not an LLM parameter)
                filtered_kwargs = {k: v for k, v in kwargs.items() if k != 'max_retries'}
                result = _invoke_with_timeout(llm, messages, timeout_seconds, **filtered_kwargs)

                if attempt > 0:
                    logger.info("LLM invocation succeeded with provider %s on retry %d", provider_name, attempt)
                else:
                    logger.info("LLM invocation succeeded with provider %s", provider_name)

                return result

            except Exception as e:
                error_msg = str(e)
                error_type = type(e).__name__

                # Log the error (without secrets)
                if _is_retryable_error(e):
                    logger.warning(
                        "LLM provider %s failed (attempt %d/%d): %s",
                        provider_name,
                        attempt + 1,
                        max_retries + 1,
                        error_type,
                    )
                else:
                    # Non-retryable error (e.g., invalid input, model not found)
                    logger.error(
                        "LLM provider %s failed with a non-retryable error: %s",
                        provider_name,
                        error_type,
                    )
                    # Don't retry non-retryable errors
                    break

                # Store error for final exception
                errors[f"{provider_name} (attempt {attempt + 1})"] = f"{error_type}: {error_msg[:200]}"

                # If this was the last retry for this provider, try next provider
                if attempt < max_retries:
                    logger.debug("Retrying with provider %s", provider_name)
                else:
                    logger.warning("Provider %s exhausted all retries, trying the next provider", provider_name)

    # All providers failed
    logger.error("All LLM providers failed. Attempted: %s", ", ".join(p.value for p in fallback_chain))
    raise LLMFallbackError(errors)

