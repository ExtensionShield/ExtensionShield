import pytest

from extension_shield.llm.clients import LLMProviderType, _get_base_llm_settings


def test_openai_key_validation_reports_no_key_material(monkeypatch):
    fake_key = "example-value-for-redaction-test"
    monkeypatch.setenv("OPENAI_API_KEY", fake_key)

    with pytest.raises(ValueError, match="Invalid OpenAI API key format") as exc:
        _get_base_llm_settings("test-model", None, provider=LLMProviderType.OPENAI)

    assert fake_key[:10] not in str(exc.value)
