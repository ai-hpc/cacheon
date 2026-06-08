"""Unit tests for validator.content_fingerprint -- mocked subprocess only."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from validator.content_fingerprint import (
    FINGERPRINT_FILE_NAME,
    check_and_register_fingerprint,
    check_duplicate,
    composite_fingerprint,
    compute_content_fingerprint,
    duplicate_submission_reason,
    load_fingerprint_registry,
    register_fingerprint,
    save_fingerprint_registry,
)
from validator.chain import CommitmentRecord
from validator.state import DUPLICATE_SUBMISSION_REASON

pytestmark = pytest.mark.unit


def _make_commitment(**overrides) -> CommitmentRecord:
    defaults = dict(
        uid=1,
        hotkey="hk_owner",
        coldkey="ck",
        commit_block=100,
        image="user/miner:v1",
        digest="sha256:" + "a" * 64,
        raw="{}",
    )
    defaults.update(overrides)
    return CommitmentRecord(**defaults)


class TestCompositeFingerprint:
    def test_empty_files_sentinel(self):
        assert composite_fingerprint({}) == composite_fingerprint({})

    def test_order_independent(self):
        files = {"/start.sh": "aa" * 32, "/cacheon/foo.bin": "bb" * 32}
        assert composite_fingerprint(files) == composite_fingerprint(
            dict(reversed(files.items()))
        )

    def test_different_content_different_fp(self):
        a = composite_fingerprint({"/start.sh": "a" * 64})
        b = composite_fingerprint({"/start.sh": "b" * 64})
        assert a != b

    def test_junk_layer_same_content_paths_match(self):
        """Different Docker layer stacks, identical hashed file bytes."""
        content = {"/draft/model.safetensors": "c" * 64, "/start.sh": "d" * 64}
        fp_a = composite_fingerprint(content)
        fp_b = composite_fingerprint(dict(content))
        assert fp_a == fp_b


class TestRegistryRules:
    def _registry_with_owner(self, fp: str, **owner) -> dict:
        defaults = dict(
            hotkey="hk_owner",
            commit_block=100,
            uid=1,
            image="user/a:v1",
            digest="sha256:" + "a" * 64,
            registered_at=1.0,
        )
        defaults.update(owner)
        return {"entries": {fp: defaults}}

    def test_no_entry_not_duplicate(self):
        assert check_duplicate({"entries": {}}, "fp1", "hk2", 200) is None

    def test_same_hotkey_allowed(self):
        reg = self._registry_with_owner("fp1", hotkey="hk1", commit_block=100)
        assert check_duplicate(reg, "fp1", "hk1", 200) is None

    def test_later_commit_different_hotkey_is_duplicate(self):
        reg = self._registry_with_owner("fp1", hotkey="hk_owner", commit_block=100)
        owner = check_duplicate(reg, "fp1", "hk_copy", 200)
        assert owner is not None
        assert owner["uid"] == 1

    def test_earlier_commit_not_duplicate_vs_registry(self):
        reg = self._registry_with_owner("fp1", hotkey="hk_late", commit_block=200)
        assert check_duplicate(reg, "fp1", "hk_early", 100) is None

    def test_register_replaces_later_owner_with_earlier(self):
        reg = self._registry_with_owner(
            "fp1", hotkey="hk_late", commit_block=200, uid=9
        )
        register_fingerprint(
            reg,
            "fp1",
            hotkey="hk_early",
            commit_block=100,
            uid=2,
            image="user/b:v1",
            digest="sha256:" + "b" * 64,
        )
        assert reg["entries"]["fp1"]["hotkey"] == "hk_early"
        assert reg["entries"]["fp1"]["uid"] == 2

    def test_duplicate_submission_reason_format(self):
        reason = duplicate_submission_reason({"uid": 7, "commit_block": 12345})
        assert reason.startswith(f"{DUPLICATE_SUBMISSION_REASON}:")
        assert "UID 7" in reason
        assert "12345" in reason


class TestRegistryPersistence:
    def test_load_missing_returns_empty(self, tmp_path):
        assert load_fingerprint_registry(tmp_path) == {"entries": {}}

    def test_round_trip(self, tmp_path):
        reg = {"entries": {"abc": {"hotkey": "hk", "commit_block": 1, "uid": 0}}}
        save_fingerprint_registry(tmp_path, reg)
        path = tmp_path / FINGERPRINT_FILE_NAME
        assert path.exists()
        loaded = load_fingerprint_registry(tmp_path)
        assert loaded["entries"]["abc"]["hotkey"] == "hk"


class TestComputeContentFingerprint:
    @patch("validator.content_fingerprint._hash_file")
    @patch("validator.content_fingerprint._file_size_bytes")
    @patch("validator.content_fingerprint._list_fingerprint_files")
    def test_hashes_listed_files(self, mock_list, mock_size, mock_hash):
        mock_list.return_value = ["/start.sh", "/draft/model.safetensors"]
        mock_size.return_value = 1024
        mock_hash.side_effect = ["a" * 64, "b" * 64]
        fp = compute_content_fingerprint("cid123")
        assert fp == composite_fingerprint(
            {"/start.sh": "a" * 64, "/draft/model.safetensors": "b" * 64}
        )

    @patch("validator.content_fingerprint._list_fingerprint_files")
    def test_infra_failure_returns_none(self, mock_list):
        mock_list.return_value = None
        assert compute_content_fingerprint("cid123") is None


class TestCheckAndRegister:
    @patch("validator.content_fingerprint.compute_content_fingerprint")
    def test_duplicate_returns_reason_without_register(self, mock_compute, tmp_path):
        fp = composite_fingerprint({"/start.sh": "a" * 64})
        mock_compute.return_value = fp
        registry = {
            "entries": {
                fp: {
                    "hotkey": "hk_owner",
                    "commit_block": 100,
                    "uid": 5,
                    "image": "user/a:v1",
                    "digest": "sha256:" + "a" * 64,
                    "registered_at": 1.0,
                }
            }
        }
        com = _make_commitment(hotkey="hk_copy", commit_block=200, uid=9)
        reason = check_and_register_fingerprint(
            registry, container_id="cid", com=com, state_dir=tmp_path
        )
        assert reason is not None
        assert DUPLICATE_SUBMISSION_REASON in reason
        assert len(registry["entries"]) == 1

    @patch("validator.content_fingerprint.compute_content_fingerprint")
    def test_success_registers_and_saves(self, mock_compute, tmp_path):
        fp = composite_fingerprint({"/start.sh": "c" * 64})
        mock_compute.return_value = fp
        registry: dict = {"entries": {}}
        com = _make_commitment()
        reason = check_and_register_fingerprint(
            registry, container_id="cid", com=com, state_dir=tmp_path
        )
        assert reason is None
        assert fp in registry["entries"]
        assert (tmp_path / FINGERPRINT_FILE_NAME).exists()
