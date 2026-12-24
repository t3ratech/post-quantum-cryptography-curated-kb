"""Tests for Issue #6 urgent PQC curation (13 watch items).

These tests assert that the urgent PQC watch items detected against
`sources/registry.yaml` (`nsa-cnsa-2-0`, `anssi-pqc`, `rbi-circulars`,
`cert-in-advisories`) are present in the KB as queue items, entries,
claims, and graph edges. They FAIL without the curation change.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from pqc_kb.loader import load_claims, load_entry, load_graph, load_source_registry
from pqc_kb.schemas import EntryFrontmatter

REPO_ROOT = Path(__file__).resolve().parent.parent
# The 4 issue #6 source registry URLs plus the 10 distinct RBI circular
# notification URLs = 13 urgent watch items total.
ISSUE_6_REGISTRY_URLS = {
    "nsa-cnsa-2-0": "https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/",
    "anssi-pqc": "https://cyber.gouv.fr/en/publications/follow-position-paper-post-quantum-cryptography",
    "rbi-circulars": "https://www.rbi.org.in/notifications_rss.xml",
    "cert-in-advisories": "https://www.cert-in.org.in/",
}
ISSUE_6_QUEUE_URLS = {
    ISSUE_6_REGISTRY_URLS["nsa-cnsa-2-0"],
    ISSUE_6_REGISTRY_URLS["anssi-pqc"],
    ISSUE_6_REGISTRY_URLS["cert-in-advisories"],
    "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13756&Mode=0",
    "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13755&Mode=0",
    "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13754&Mode=0",
    "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13753&Mode=0",
    "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13752&Mode=0",
    "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13751&Mode=0",
    "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13750&Mode=0",
    "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13749&Mode=0",
    "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13748&Mode=0",
    "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13747&Mode=0",
}


def _issue6_queue_items() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for raw_line in (REPO_ROOT / "queue" / "inbox.jsonl").read_text(
        encoding="utf-8"
    ).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        item = json.loads(line)
        if item["source_id"] in ISSUE_6_REGISTRY_URLS:
            items.append(item)
    return items


def test_inbox_contains_all_13_issue6_watch_items() -> None:
    """All 13 urgent watch items from issue #6 are enqueued."""
    items = _issue6_queue_items()
    assert len(items) == 13
    for item in items:
        assert item["tier"] == "T1"
        assert item["priority"] == "urgent"
        assert item["sha256"] is None
        assert item["r2_key"] is None


def test_inbox_item_urls_match_issue6() -> None:
    """Queue item URLs exactly match the issue #6 watch list."""
    urls = {item["url"] for item in _issue6_queue_items()}
    assert urls == ISSUE_6_QUEUE_URLS


def test_registry_tracks_all_issue6_sources() -> None:
    """All issue #6 sources are present and enabled in sources/registry.yaml."""
    registry = load_source_registry(REPO_ROOT / "sources" / "registry.yaml")
    by_id = {src.id: src for src in registry.sources}
    for source_id, expected_url in ISSUE_6_REGISTRY_URLS.items():
        assert source_id in by_id, f"Registry missing source {source_id!r}"
        assert by_id[source_id].enabled is True
        assert by_id[source_id].url == expected_url


def test_new_kb_entries_exist_for_issue6_sources() -> None:
    """New KB entries exist for anssi-pqc, rbi-circulars, cert-in-advisories."""
    expected_ids = {"anssi-pqc-position-paper", "rbi-circulars", "cert-in-advisories"}
    entry_files = list((REPO_ROOT / "kb" / "entries").rglob("*.md"))
    found_ids: set[str] = set()
    for entry_file in entry_files:
        frontmatter = EntryFrontmatter.model_validate(
            yaml.safe_load(
                entry_file.read_text(encoding="utf-8").split("---")[1]
            )
        )
        found_ids.add(frontmatter.id)
    assert expected_ids.issubset(found_ids), (
        f"Missing issue #6 KB entries: {expected_ids - found_ids}"
    )


def test_issue6_entries_have_no_invented_hashes() -> None:
    """Pending sources in issue #6 entries must not have invented sha256/r2_key."""
    entry_ids = ("anssi-pqc-position-paper", "rbi-circulars", "cert-in-advisories")
    matches_by_id: dict[str, Path] = {}
    for entry_file in (REPO_ROOT / "kb" / "entries").rglob("*.md"):
        parsed = load_entry(entry_file)
        if parsed.frontmatter.id in entry_ids:
            matches_by_id[parsed.frontmatter.id] = entry_file
    for entry_id in entry_ids:
        assert entry_id in matches_by_id, f"Entry file not found for {entry_id}"
        parsed = load_entry(matches_by_id[entry_id])
        for src in parsed.frontmatter.sources:
            if src.snapshot_status == "pending":
                assert src.sha256 is None
                assert src.r2_key is None


def test_issue6_claims_present_for_each_new_entry() -> None:
    """Atomic claims exist for each issue #6 KB entry."""
    claims = load_claims(REPO_ROOT / "kb" / "claims.jsonl")
    claim_entry_ids = {claim.entry_id for claim in claims}
    assert "anssi-pqc-position-paper" in claim_entry_ids
    assert "rbi-circulars" in claim_entry_ids
    assert "cert-in-advisories" in claim_entry_ids
    # NSA CNSA 2.0 watch claim present
    assert any(claim.claim_id == "clm-nsa-cnsa20-watch-001" for claim in claims)


def test_issue6_graph_edges_connect_new_entries() -> None:
    """Graph edges connect each issue #6 entry into the lineage graph."""
    graph = load_graph(REPO_ROOT / "kb" / "graph.json")
    edge_sources = {edge.source for edge in graph.edges}
    assert "nsa-cnsa-2-0" in edge_sources
    assert "anssi-pqc-position-paper" in edge_sources
    assert "rbi-circulars" in edge_sources
    assert "cert-in-advisories" in edge_sources


def test_issue6_claims_fail_closed_on_pending_sources() -> None:
    """Issue #6 claims on pending sources are not quote_verified and have no invented sha256."""
    claims = load_claims(REPO_ROOT / "kb" / "claims.jsonl")
    entry_map: dict[str, EntryFrontmatter] = {}
    for entry_file in (REPO_ROOT / "kb" / "entries").rglob("*.md"):
        parsed = load_entry(entry_file)
        entry_map[parsed.frontmatter.id] = parsed.frontmatter
    for claim in claims:
        if claim.entry_id not in entry_map:
            continue
        entry = entry_map[claim.entry_id]
        if entry.id in (
            "anssi-pqc-position-paper",
            "rbi-circulars",
            "cert-in-advisories",
            "nsa-cnsa-2-0",
        ):
            assert claim.quote_verified is False
            assert claim.source_sha256 is None
