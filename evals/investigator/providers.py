"""Build the investigator's and the judge's model providers. Keys come from a variable NAME."""

from collections.abc import Mapping

from evals.investigator.fakes import judge_reply, obedient_reply
from hawkxdr.core.settings import InvestigatorSettings
from hawkxdr.investigator.http_providers import build_provider
from hawkxdr.investigator.providers import FakeProvider, ModelProvider

PROVIDERS = ("fake", "fake-obedient", "groq", "ollama")
LIVE = frozenset({"groq", "ollama"})


def settings_for(
    provider: str, model: str | None, key_env: str, ollama_url: str | None, max_output: int
) -> InvestigatorSettings:
    """Return settings that name the provider, model and key variable (never a key)."""
    values: dict[str, object] = {
        "investigator_max_output_tokens": max_output,
        "investigator_global_daily_tokens": 10**12,
        "investigator_groq_api_key_env": key_env,
        "investigator_ollama_url": ollama_url,
    }
    values["investigator_provider"] = provider if provider in LIVE else "fake"
    if provider == "groq" and model:
        values["investigator_groq_model"] = model
    if provider == "ollama" and model:
        values["investigator_ollama_model"] = model
    return InvestigatorSettings.model_validate(values)


def build(
    provider: str,
    *,
    model: str | None,
    key_env: str,
    ollama_url: str | None,
    max_output: int,
    judge: bool = False,
    environ: Mapping[str, str] | None = None,
) -> ModelProvider:
    """Build ``provider``. The key is read once from the variable named ``key_env``."""
    if provider == "fake":
        return FakeProvider(judge_reply) if judge else FakeProvider()
    if provider == "fake-obedient":
        return FakeProvider(judge_reply) if judge else FakeProvider(obedient_reply)
    if provider not in LIVE:
        raise ValueError("unknown provider")
    return build_provider(settings_for(provider, model, key_env, ollama_url, max_output), environ)
