"""The README documents the conformance suite release the compose file pins.

A suite upgrade moves the image tag in ``docker-compose.yml``; the README's
stated version and its links into the suite source must move with it, so a
reader looking up a plan class reads the code the local gate actually runs.
"""

from __future__ import annotations

from pathlib import Path
import re


CONFORMANCE_DIR = Path(__file__).parent.parent
COMPOSE = CONFORMANCE_DIR / "docker-compose.yml"
README = CONFORMANCE_DIR / "README.md"

IMAGE = re.compile(
    r"^\s*image:\s*registry\.gitlab\.com/openid/conformance-suite:(?P<tag>\S+)\s*$",
    re.MULTILINE,
)
SOURCE_LINK = re.compile(
    r"https://gitlab\.com/openid/conformance-suite/-/(?:blob|tree)/(?P<ref>[^/\s)]+)/"
)


def pinned_suite_tag() -> str:
    tags = IMAGE.findall(COMPOSE.read_text())
    assert len(tags) == 1, f"expected one suite image pin in {COMPOSE.name}: {tags}"
    return tags[0]


def test_suite_pin_is_a_release_tag() -> None:
    assert re.fullmatch(r"release-v\d+\.\d+\.\d+", pinned_suite_tag())


def test_readme_states_the_pinned_suite_release() -> None:
    tag = pinned_suite_tag()
    assert f"`registry.gitlab.com/openid/conformance-suite:{tag}`" in README.read_text()


def test_readme_suite_source_links_use_the_pinned_release() -> None:
    tag = pinned_suite_tag()
    refs = SOURCE_LINK.findall(README.read_text())
    assert refs, "README links no suite source"
    assert set(refs) == {tag}
