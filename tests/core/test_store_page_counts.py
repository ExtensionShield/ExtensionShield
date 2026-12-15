"""Users and ratings as the store page shows them once its tags are removed."""

import pytest

from extension_shield.core.store_page import _ratings_count, _user_count, parse_listing

# The stats line of a current store page: the average, then "Ratings are ...",
# then the count of ratings and the users, with no space between them.
PAGE = (
    "Featured4.0Ratings are updated daily and may not reflect the most recent "
    "reviews.374 ratings100Kusers2026latest"
)


@pytest.mark.parametrize(
    "text, users",
    [
        (PAGE, 100_000),
        ("5.2K ratings5Musers2026", 5_000_000),
        ("7 ratings782users2026", 782),
        ("9,000,000+ users", 9_000_000),
        ("1 user", 1),
        ("no figures here", None),
    ],
)
def test_user_count(text, users):
    assert _user_count(text) == users


@pytest.mark.parametrize(
    "text, ratings",
    [
        (PAGE, 374),
        ("Featured3.6Ratings are updated daily.5.2K ratings5Musers", 5_200),
        ("2.6K ratings40Kusers", 2_600),
        ("1 rating", 1),
        # The average before "Ratings are" is not a count.
        ("Featured4.9Ratings are updated daily", None),
    ],
)
def test_ratings_count(text, ratings):
    assert _ratings_count(text) == ratings


def test_parse_listing_reads_both_from_a_page():
    html = f"<html><body><h1>Bass Booster</h1><div>{PAGE}</div></body></html>"
    listing = parse_listing(html)
    assert listing["user_count"] == 100_000
    assert listing["ratings_count"] == 374
