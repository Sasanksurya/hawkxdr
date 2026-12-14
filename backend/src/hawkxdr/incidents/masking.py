"""Remove personal data and secrets from text, with Presidio. Worker side only.

Runs offline: the language model is an installed package, and no recognizer that
looks anything up is loaded. Nothing here logs or raises with the text in it.
"""

import functools
import logging
import unicodedata
from collections import Counter
from dataclasses import dataclass

import spacy.util
from presidio_analyzer import (
    AnalyzerEngine,
    Pattern,
    PatternRecognizer,
    RecognizerRegistry,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NerModelConfiguration, SpacyNlpEngine
from presidio_analyzer.predefined_recognizers import IpRecognizer, PhoneRecognizer, SpacyRecognizer

from hawkxdr.incidents import patterns

MODEL = "en_core_web_sm"
INPUT_CHARS = 4096
# A cut text also loses its end, so half of a card number or key cannot survive.
_CUT_MARGIN = 64
# Where two findings overlap, the earliest here names the result.
_PRIORITY = (
    *patterns.SECRETS,
    "EMAIL_ADDRESS",
    "CREDIT_CARD",
    "IN_AADHAAR",
    "IN_PAN",
    "US_SSN",
    "IP_ADDRESS",
    "PHONE_NUMBER",
    "PERSON",
)
_SHAPES: dict[str, tuple[str, ...]] = {
    "EMAIL_ADDRESS": (patterns.EMAIL,),
    # Shapes only, without checksums: a mistyped number is still somebody's.
    "IN_AADHAAR": (r"(?<![\w-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\w-])",),
    "IN_PAN": (r"(?i)\b[A-Z]{5}\d{4}[A-Z]\b",),
    "US_SSN": (r"(?<![\d-])\d{3}[- ]\d{2}[- ]\d{4}(?![\d-])",),
    "PHONE_NUMBER": (
        r"(?<![\w+])\+\d[\d ().-]{7,16}\d(?!\d)",
        r"(?<![\w-])[6-9]\d{4}[ -]?\d{5}(?![\w-])",
        r"(?<!\d)\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)",
    ),
}
_CARD = r"(?<![\d.])\d([ -]?\d){12,18}(?![\d.]?\d)"


@dataclass(frozen=True, slots=True)
class Masked:
    """Text with findings replaced by ``<TYPE>``, and how many of each were replaced."""

    text: str
    counts: Counter[str]


def _luhn(digits: str) -> bool:
    total = 0
    for position, char in enumerate(reversed(digits)):
        value = int(char) * (2 if position % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


class _CardRecognizer(PatternRecognizer):
    def validate_result(self, pattern_text: str) -> bool:
        return _luhn("".join(char for char in pattern_text if char.isdigit()))


def _recognizer(label: str, expressions: tuple[str, ...]) -> PatternRecognizer:
    return PatternRecognizer(
        supported_entity=label,
        patterns=[Pattern(f"{label}-{n}", regex, 0.8) for n, regex in enumerate(expressions)],
        # Presidio's default ignores case, which the guard's patterns do not.
        global_regex_flags=0,
    )


def clean(text: str) -> str:
    """Normalize ``text`` and drop control and invisible characters, which can split a match."""
    normalized = unicodedata.normalize("NFKC", text)
    return "".join(
        char
        for char in normalized
        if char in "\n\t" or unicodedata.category(char) not in ("Cc", "Cf", "Cs")
    )


def bounded(text: str) -> str:
    """Return at most ``INPUT_CHARS`` of ``text``, never ending part way through a value."""
    if len(text) <= INPUT_CHARS:
        return text
    head = text[:INPUT_CHARS]
    end = max(head.rfind(" "), head.rfind("\n"), head.rfind("\t"))
    return head[: max(end - _CUT_MARGIN, 0)]


class Masker:
    """A loaded Presidio analyzer. Loading takes seconds; make one per process."""

    def __init__(self) -> None:
        """Load the model, or raise if it is not installed. Nothing is ever downloaded."""
        # Presidio would otherwise try to download a missing model.
        if not spacy.util.is_package(MODEL):
            raise RuntimeError(f"spaCy model {MODEL} is not installed")
        for name in ("presidio-analyzer", "presidio_analyzer"):
            logging.getLogger(name).setLevel(logging.CRITICAL)
        nlp = SpacyNlpEngine(
            models=[{"lang_code": "en", "model_name": MODEL}],
            ner_model_configuration=NerModelConfiguration(
                model_to_presidio_entity_mapping={"PERSON": "PERSON"},
                labels_to_ignore=[
                    "CARDINAL",
                    "DATE",
                    "EVENT",
                    "FAC",
                    "GPE",
                    "LANGUAGE",
                    "LAW",
                    "LOC",
                    "MONEY",
                    "NORP",
                    "ORDINAL",
                    "ORG",
                    "PERCENT",
                    "PRODUCT",
                    "QUANTITY",
                    "TIME",
                    "WORK_OF_ART",
                ],
            ),
        )
        nlp.load()
        registry = RecognizerRegistry(supported_languages=["en"])
        for label, expressions in {**patterns.SECRETS, **_SHAPES}.items():
            registry.add_recognizer(_recognizer(label, expressions))
        registry.add_recognizer(
            _CardRecognizer(
                supported_entity="CREDIT_CARD",
                patterns=[Pattern("card", _CARD, 0.5)],
                global_regex_flags=0,
            )
        )
        registry.add_recognizer(IpRecognizer())
        registry.add_recognizer(PhoneRecognizer(supported_regions=("US", "GB", "IN")))
        registry.add_recognizer(SpacyRecognizer(supported_entities=["PERSON"]))
        self._analyzer = AnalyzerEngine(
            registry=registry, nlp_engine=nlp, supported_languages=["en"]
        )

    def mask(self, text: str) -> Masked:
        """Return ``text`` with personal data and secrets replaced.

        Text beyond ``INPUT_CHARS`` is dropped, not returned unmasked.
        """
        text = bounded(clean(text))
        found = self._analyzer.analyze(text=text, language="en") if text else []
        counts: Counter[str] = Counter()
        pieces: list[str] = []
        done = 0
        for start, end, label in _merge(found):
            pieces += [text[done:start], f"<{label}>"]
            counts[label] += 1
            done = end
        return Masked("".join([*pieces, text[done:]]), counts)


def _merge(found: list[RecognizerResult]) -> list[tuple[int, int, str]]:
    """Join overlapping findings, so no part of either is left readable."""
    merged: list[tuple[int, int, str]] = []
    for result in sorted(found, key=lambda r: (r.start, r.end)):
        if merged and result.start < merged[-1][1]:
            start, end, label = merged[-1]
            label = min(label, result.entity_type, key=_PRIORITY.index)
            merged[-1] = (start, max(end, result.end), label)
        else:
            merged.append((result.start, result.end, result.entity_type))
    return merged


@functools.cache
def default_masker() -> Masker:
    """Return the process's masker, loading it on first use."""
    return Masker()
