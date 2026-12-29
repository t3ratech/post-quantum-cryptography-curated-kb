from __future__ import annotations

import json
import re
from pathlib import Path
from typing import cast

import yaml

from pqc_kb.loader import validate_repo
from pqc_kb.schemas import (
    AtomicClaim,
    CredibilityConfig,
    EntryFrontmatter,
    GraphDocument,
    RalphState,
    RetrievalConfig,
    SourceRegistry,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_R2_KEY_RE = re.compile(r"^sha256/([0-9a-f]{2})/([0-9a-f]{64})\.[a-z0-9]+$")


def _split_frontmatter(markdown_text: str) -> dict[str, object]:
    lines = markdown_text.splitlines()
    assert lines and lines[0].strip() == "---", "Missing opening YAML frontmatter fence"
    end_idx = next(
        (idx for idx, line in enumerate(lines[1:], start=1) if line.strip() == "---"),
        None,
    )
    assert end_idx is not None, "Missing closing YAML frontmatter fence"
    raw_yaml = "\n".join(lines[1:end_idx])
    parsed: object = yaml.safe_load(raw_yaml)
    assert isinstance(parsed, dict)
    typed_dict = cast(dict[object, object], parsed)
    return {str(k): v for k, v in typed_dict.items()}


def test_validate_repo_passes() -> None:
    report = validate_repo(REPO_ROOT)
    assert report.ok is True
    assert report.errors == []


def test_configs_and_registry_parse_cleanly() -> None:
    cred_raw: object = yaml.safe_load(
        (REPO_ROOT / "config" / "credibility.yaml").read_text(encoding="utf-8")
    )
    cred_cfg = CredibilityConfig.model_validate(cred_raw)
    assert cred_cfg.min_publish_score == 70

    ret_raw: object = yaml.safe_load(
        (REPO_ROOT / "config" / "retrieval.yaml").read_text(encoding="utf-8")
    )
    ret_cfg = RetrievalConfig.model_validate(ret_raw)
    assert ret_cfg.embedding_dim == 384

    reg_raw: object = yaml.safe_load(
        (REPO_ROOT / "sources" / "registry.yaml").read_text(encoding="utf-8")
    )
    registry = SourceRegistry.model_validate(reg_raw)
    assert len(registry.sources) >= 15


def test_seed_entries_claims_graph_and_state_integrity() -> None:
    entry_files = sorted((REPO_ROOT / "kb" / "entries").rglob("*.md"))
    assert len(entry_files) >= 11

    entries_by_id: dict[str, EntryFrontmatter] = {}
    for entry_file in entry_files:
        fm_dict = _split_frontmatter(entry_file.read_text(encoding="utf-8"))
        entry = EntryFrontmatter.model_validate(fm_dict)
        entries_by_id[entry.id] = entry

        for src in entry.sources:
            if src.snapshot_status == "pending":
                assert src.sha256 is None, (
                    f"{entry.id}: pending source must not have invented sha256"
                )
                assert src.r2_key is None, (
                    f"{entry.id}: pending source must not have invented r2_key"
                )
            elif src.snapshot_status == "archived":
                assert src.sha256 is not None and _SHA256_RE.match(src.sha256), (
                    f"{entry.id}: archived source must have a valid 64-char hex sha256"
                )
                assert src.r2_key is not None, (
                    f"{entry.id}: archived source must have an r2_key"
                )
                m = _R2_KEY_RE.match(src.r2_key)
                valid_r2 = (
                    m is not None
                    and m.group(1) == src.sha256[:2]
                    and m.group(2) == src.sha256
                )
                assert valid_r2, (
                    f"{entry.id}: archived r2_key {src.r2_key!r} must match "
                    f"sha256/<prefix>/<digest>.<ext> for {src.sha256}"
                )

    claims_path = REPO_ROOT / "kb" / "claims.jsonl"
    claim_lines = [
        line
        for line in claims_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(claim_lines) >= 24

    for line in claim_lines:
        claim = AtomicClaim.model_validate(json.loads(line))
        assert claim.entry_id in entries_by_id, (
            f"Claim {claim.claim_id} references unknown entry_id {claim.entry_id}"
        )
        parent_entry = entries_by_id[claim.entry_id]
        if all(src.snapshot_status == "pending" for src in parent_entry.sources):
            assert claim.quote_verified is False, (
                f"Claim {claim.claim_id} cannot be quote_verified=True "
                "while parent sources are pending"
            )
            assert claim.source_sha256 is None, (
                f"Claim {claim.claim_id} must not have invented source_sha256"
            )

    graph_raw: object = json.loads(
        (REPO_ROOT / "kb" / "graph.json").read_text(encoding="utf-8")
    )
    graph = GraphDocument.model_validate(graph_raw)
    assert len(graph.edges) >= 18
    connected_nodes: set[str] = set()
    for edge in graph.edges:
        assert edge.entry_id in entries_by_id, (
            f"Graph edge {edge.source}->{edge.target} references "
            f"unknown entry_id {edge.entry_id}"
        )
        connected_nodes.add(edge.source)
        connected_nodes.add(edge.target)

    for entry_id in entries_by_id:
        assert entry_id in connected_nodes, (
            f"Entry {entry_id} is not connected to any edge in kb/graph.json"
        )

    ralph_raw: object = json.loads(
        (REPO_ROOT / "queue" / "ralph_state.json").read_text(encoding="utf-8")
    )
    state = RalphState.model_validate(ralph_raw)
    assert state.schema_version == "1.0"


def test_issue_33_pqc_curation_items_present() -> None:
    """Issue #33 requires curating exactly 13 PQC watch items.

    Each item must appear as an AtomicClaim in kb/claims.jsonl whose source_url
    matches the issue's watch URL, and each corresponding entry markdown must
    carry the issue's source ID marker (e.g. rbi-circulars:9cbeb1ae8dd7).
    Fails closed without the change.
    """
    import json

    claims_path = REPO_ROOT / "kb" / "claims.jsonl"
    claims = [
        json.loads(line)
        for line in claims_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    claim_urls = {c.get("source_url", "") for c in claims}

    expected: dict[str, str] = {
        # entry_id -> source_url from issue #33 watch
        "nsa-cnsa-2-0": "https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/",
        "anssi-pqc": "https://messervices.cyber.gouv.fr/guides/en-follow-position-paper-post-quantum-cryptography",
        "cert-in-advisories": "https://www.cert-in.org.in/",
        "rbi-payment-systems-miscellaneous-directions-2026": "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13808&Mode=0",
        "rbi-digital-payments-customer-protection-directions-2026": "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13807&Mode=0",
        "rbi-payment-systems-operational-governance-directions-2026": "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13806&Mode=0",
        "rbi-asset-reconstruction-companies-second-amendment-directions-2026": "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13805&Mode=0",
        "rbi-credit-information-companies-amendment-directions-2026": "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13804&Mode=0",
        "rbi-nbfc-governance-second-amendment-directions-2026": "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13803&Mode=0",
        "rbi-rural-co-op-banks-governance-second-amendment-directions-2026": "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13802&Mode=0",
        "rbi-urban-co-op-banks-governance-second-amendment-directions-2026": "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13801&Mode=0",
        "rbi-all-india-financial-institutions-miscellaneous-amendment-directions-2026": "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13800&Mode=0",
        "rbi-regional-rural-banks-governance-amendment-directions-2026": "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13799&Mode=0",
    }
    expected_ids: dict[str, str] = {
        "nsa-cnsa-2-0": "nsa-cnsa-2-0:a8195ffed2c6",
        "anssi-pqc": "anssi-pqc:65411ad69a86",
        "cert-in-advisories": "cert-in-advisories:056383dd1ceb",
        "rbi-payment-systems-miscellaneous-directions-2026": (
            "rbi-circulars:9cbeb1ae8dd7"
        ),
        "rbi-digital-payments-customer-protection-directions-2026": (
            "rbi-circulars:e4b49f8aa02b"
        ),
        "rbi-payment-systems-operational-governance-directions-2026": (
            "rbi-circulars:2efa1f9d30bf"
        ),
        "rbi-asset-reconstruction-companies-second-amendment-directions-2026": (
            "rbi-circulars:bbf3bdef0aee"
        ),
        "rbi-credit-information-companies-amendment-directions-2026": (
            "rbi-circulars:eecfd7da12c1"
        ),
        "rbi-nbfc-governance-second-amendment-directions-2026": (
            "rbi-circulars:a4feab83470e"
        ),
        "rbi-rural-co-op-banks-governance-second-amendment-directions-2026": (
            "rbi-circulars:0edfa759c135"
        ),
        "rbi-urban-co-op-banks-governance-second-amendment-directions-2026": (
            "rbi-circulars:593272f5b9ad"
        ),
        "rbi-all-india-financial-institutions-miscellaneous-amendment-directions-2026": (
            "rbi-circulars:9e04f8e39b91"
        ),
        "rbi-regional-rural-banks-governance-amendment-directions-2026": (
            "rbi-circulars:e121b1f61327"
        ),
    }

    missing_claims = [u for u in expected.values() if u not in claim_urls]
    assert not missing_claims, f"Issue #33: missing claims for URLs: {missing_claims}"

    for entry_id, expected_url in expected.items():
        entry_file = REPO_ROOT / "kb" / "entries" / "compliance" / f"{entry_id}.md"
        if not entry_file.exists():
            entry_file = REPO_ROOT / "kb" / "entries" / "standards" / f"{entry_id}.md"
        if not entry_file.exists():
            entry_file = REPO_ROOT / "kb" / "entries" / "migration" / f"{entry_id}.md"
        assert entry_file.exists(), f"Issue #33: missing entry {entry_id}"

        raw = entry_file.read_text(encoding="utf-8")
        assert expected_url in raw, (
            f"Issue #33: entry {entry_id} missing watch URL {expected_url}"
        )
        assert expected_ids[entry_id] in raw, (
            f"Issue #33: entry {entry_id} missing source ID {expected_ids[entry_id]}"
        )

        # At least one claim tied to this entry must use the expected watch URL.
        watch_claims = [
            c
            for c in claims
            if c.get("entry_id") == entry_id and c["source_url"] == expected_url
        ]
        assert watch_claims, (
            f"Issue #33: entry {entry_id} has no claim for watch URL {expected_url}"
        )

        frontmatter = _split_frontmatter(raw)
        assert frontmatter.get("id") == entry_id
        sources = cast(list[object], frontmatter.get("sources", []))
        assert isinstance(sources, list) and len(sources) >= 1
        first_source = cast(dict[str, object], sources[0])
        assert first_source.get("url") == expected_url
        assert first_source.get("sha256") is None
        assert first_source.get("r2_key") is None
        assert first_source.get("snapshot_status") == "pending"
