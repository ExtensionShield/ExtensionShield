"""Store-listing reputation, as judged by the language model.

Simple checks on the listing (ratings, developer contact, privacy policy,
badges, last update) produce observations. The model weighs them with the
listing and returns a level and a short summary, which this analyzer reports
as text. Without a model answer the analyzer fails and its result is None.
"""

import logging
import os
from datetime import datetime
from typing import Dict, List, Optional

from dateutil.parser import parse as parse_date
from dateutil.relativedelta import relativedelta
from dotenv import load_dotenv
from langchain_core.output_parsers import JsonOutputParser
from langchain_core.prompts import PromptTemplate

from extension_shield.core.analyzers import BaseAnalyzer
from extension_shield.governance.tool_adapters import privacy_policy_state
from extension_shield.llm.prompts import get_prompts

load_dotenv()
logger = logging.getLogger(__name__)

PERSONAL_MAIL_DOMAINS = ("gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "protonmail.com")


def _or(value, default):
    return default if value is None else value


def audience_observations(listing: Dict) -> List[str]:
    """Ratings against users. A small audience is noted, never treated as a risk."""
    users = _or(listing.get("user_count"), 0)
    ratings = _or(listing.get("ratings_count"), 0)
    rating = _or(listing.get("rating"), 0.0)
    notes = []
    if users > 1000 and ratings > 0 and ratings / users < 0.01:
        notes.append(f"Under 1% of users have rated it ({ratings / users:.4f}).")
    if 0 < users < 50:
        notes.append(f"Only {users} users, which is usual for new or specialised tools and not a risk in itself.")
    if ratings == 0:
        notes.append("No ratings yet, so few users have vouched for it.")
    elif 0 < ratings < 10 and users > 500:
        notes.append(f"Only {ratings} ratings for its number of users.")
    if 0 < rating < 3.0:
        notes.append(f"Average rating {rating}, below 3.0.")
    return notes


def developer_observations(listing: Dict) -> List[str]:
    website = listing.get("developer_website") or ""
    email = listing.get("developer_email") or ""
    name = listing.get("developer_name") or ""
    notes = []
    if not website:
        notes.append("No developer website.")
    if email and any(domain in email.lower() for domain in PERSONAL_MAIL_DOMAINS):
        notes.append(f"Developer uses a personal email address ({email}).")
    if name and len(name) < 3:
        notes.append(f"Developer name is very short ({name}).")
    if privacy_policy_state(listing) is False:
        notes.append("No privacy policy.")
    return notes


def badge_observations(listing: Dict) -> List[str]:
    notes = []
    if not listing.get("follows_best_practices", False):
        notes.append("No 'Follows recommended practices' badge.")
    if not listing.get("is_featured", False):
        notes.append("Not featured.")
    return notes


def update_observations(listing: Dict) -> List[str]:
    try:
        updated = listing.get("last_updated", "")
        if not updated:
            return []
        when = parse_date(updated, fuzzy=True)
        if when < datetime.now() - relativedelta(years=1):
            return [f"Last updated {when.date()}, more than a year ago."]
    except Exception as exc:
        logger.warning("Could not read the last-updated date: %s", exc)
    return []


def listing_observations(listing: Dict) -> List[str]:
    return (
        audience_observations(listing)
        + developer_observations(listing)
        + badge_observations(listing)
        + update_observations(listing)
    )


def _prompt(listing: Dict, observations: List[str]) -> PromptTemplate:
    template = get_prompts("webstore_analysis").get("webstore_analysis")
    if not template:
        raise NotImplementedError
    values = {
        "extension_name": listing.get("title", "Unknown"),
        "category": listing.get("category", "Unknown"),
        "user_count": str(listing.get("user_count", "Unknown")),
        "rating": str(listing.get("rating", "Unknown")),
        "ratings_count": str(listing.get("ratings_count", "Unknown")),
        "last_updated": listing.get("last_updated", "Unknown"),
        "version": listing.get("version", "Unknown"),
        "developer_name": listing.get("developer_name", "Unknown"),
        "developer_email": listing.get("developer_email", "Unknown"),
        "developer_website": listing.get("developer_website", "Not provided"),
        "follows_best_practices": str(listing.get("follows_best_practices", False)),
        "is_featured": str(listing.get("is_featured", False)),
        "has_privacy_policy": {True: "True", False: "False"}.get(privacy_policy_state(listing), "Unknown"),
        "red_flags": "\n -".join(observations),
    }
    return PromptTemplate(input_variables=list(values), template=template).partial(**values)


def describe_assessment(answer: Optional[Dict]) -> str:
    """The model's answer as the report's text."""
    text = "Chrome extension risk assessment based on WebStore reputation analysis:\n"
    if not answer:
        return text + " - Unable to perform analysis.\n"
    summary, level = answer.get("risk_summary"), answer.get("risk_level")
    if summary and level:
        return text + f" - Overall Risk Level: {level}\n - Summary: {summary}\n"
    return text + " - Incomplete analysis results.\n"


class WebstoreAnalyzer(BaseAnalyzer):
    """Reports the model's reading of the store listing."""

    def __init__(self):
        super().__init__(name="WebstoreAnalyzer")

    def analyze(
        self, extension_dir: str, manifest: Optional[Dict] = None, metadata: Optional[Dict] = None
    ) -> Optional[Dict]:
        if metadata is None:
            return None
        observations = listing_observations(metadata)
        logger.info("Store listing: %d observations", len(observations))
        return {"webstore_analysis": self._ask_model(metadata, observations)}

    @staticmethod
    def _ask_model(listing: Dict, observations: List[str]) -> str:
        from extension_shield.llm.clients.fallback import invoke_with_fallback

        response = invoke_with_fallback(
            messages=_prompt(listing, observations).format_prompt().to_messages(),
            model_name=os.getenv("LLM_MODEL", "rits/openai/gpt-oss-20b"),
            model_parameters={"temperature": 0.05, "max_tokens": 1024},
        )
        answer = JsonOutputParser().parse(response.content if hasattr(response, "content") else str(response))
        return describe_assessment(answer)
