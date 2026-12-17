"""A model client refuses every call made without a permit."""

import threading
from unittest.mock import MagicMock, patch

import pytest
from langchain_core.messages import HumanMessage

from extension_shield.llm import clients
from extension_shield.llm.clients import fallback
from extension_shield.llm.clients.permit import (
    ModelCallNotPermitted,
    permit_model_calls,
    require_permit,
)
from extension_shield.llm.clients.provider_type import LLMProviderType

MESSAGES = [HumanMessage(content="hello")]


def test_no_permit_no_provider_is_tried():
    with (
        patch.object(fallback, "get_chat_llm_client") as build,
        patch.object(fallback, "_parse_fallback_chain") as chain,
    ):
        with pytest.raises(ModelCallNotPermitted):
            fallback.invoke_with_fallback(messages=MESSAGES, model_name="any")
    build.assert_not_called()
    chain.assert_not_called()


def test_no_permit_no_client_is_built():
    with patch.object(clients, "_client_class") as client_class:
        with pytest.raises(ModelCallNotPermitted):
            clients.get_chat_llm_client(provider_override=LLMProviderType.OPENAI)
    client_class.assert_not_called()


def test_a_permit_lets_the_call_through():
    model = MagicMock()
    model.invoke.return_value = "answer"
    with (
        patch.object(fallback, "_parse_fallback_chain", return_value=[LLMProviderType.OPENAI]),
        patch.object(fallback, "get_chat_llm_client", return_value=model),
        permit_model_calls(),
    ):
        assert fallback.invoke_with_fallback(messages=MESSAGES, model_name="any") == "answer"


def test_the_permit_ends_with_its_block():
    with permit_model_calls():
        require_permit()
    with pytest.raises(ModelCallNotPermitted):
        require_permit()


def test_the_permit_ends_when_the_block_fails():
    with pytest.raises(ValueError):
        with permit_model_calls():
            raise ValueError("boom")
    with pytest.raises(ModelCallNotPermitted):
        require_permit()


def test_a_new_thread_has_no_permit():
    seen = []

    def work():
        try:
            require_permit()
            seen.append("permitted")
        except ModelCallNotPermitted:
            seen.append("refused")

    with permit_model_calls():
        thread = threading.Thread(target=work)
        thread.start()
        thread.join()
    assert seen == ["refused"]
