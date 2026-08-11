"""Real OpenPyXL write-only resource lifecycle coverage."""

from pathlib import Path

import pytest
from openpyxl.worksheet import _writer as worksheet_writer

from app.services import reports


@pytest.fixture
def captured_temp_paths(monkeypatch):
    original_create = worksheet_writer.create_temporary_file
    captured: list[str] = []

    def capture_create(*args, **kwargs):
        path = original_create(*args, **kwargs)
        captured.append(path)
        return path

    monkeypatch.setattr(worksheet_writer, "create_temporary_file", capture_create)
    try:
        yield captured
    finally:
        for path in captured:
            Path(path).unlink(missing_ok=True)
        captured_set = set(captured)
        worksheet_writer.ALL_TEMP_FILES[:] = [
            path
            for path in worksheet_writer.ALL_TEMP_FILES
            if path not in captured_set
        ]


def _temp_state() -> tuple[list[str], dict[str, bool]]:
    paths = list(worksheet_writer.ALL_TEMP_FILES)
    return paths, {path: Path(path).exists() for path in paths}


def _assert_temp_state_unchanged(
    baseline_paths: list[str], baseline_exists: dict[str, bool]
) -> None:
    assert baseline_paths == worksheet_writer.ALL_TEMP_FILES
    assert {path: Path(path).exists() for path in baseline_paths} == baseline_exists


def _assert_captured_temp_paths_removed(captured: list[str]) -> None:
    assert captured
    for path in captured:
        assert path not in worksheet_writer.ALL_TEMP_FILES
        assert not Path(path).exists()


def test_real_xlsx_success_restores_openpyxl_temp_state(captured_temp_paths):
    baseline_paths, baseline_exists = _temp_state()
    raw, extension = reports.render_rows([{"account_name": "alice"}], "xlsx")

    assert extension == "xlsx"
    assert raw.startswith(b"PK")
    _assert_temp_state_unchanged(baseline_paths, baseline_exists)
    _assert_captured_temp_paths_removed(captured_temp_paths)


def test_real_xlsx_size_overflow_restores_openpyxl_temp_state(
    monkeypatch, captured_temp_paths
):
    baseline_paths, baseline_exists = _temp_state()
    monkeypatch.setattr(reports, "MAX_RAW_ARTIFACT_BYTES", 1_024)
    with pytest.raises(
        reports.ReportSizeLimitExceeded,
        match="^report artifact exceeds maximum raw size of 1024 bytes$",
    ):
        reports.render_rows([], "xlsx")

    _assert_temp_state_unchanged(baseline_paths, baseline_exists)
    _assert_captured_temp_paths_removed(captured_temp_paths)


def test_real_xlsx_other_save_failure_restores_temp_state_and_primary_error(
    monkeypatch, captured_temp_paths
):
    baseline_paths, baseline_exists = _temp_state()
    original_write = reports._LimitedBytesIO.write
    failed = False

    def fail_first_write(self, data):
        nonlocal failed
        if not failed:
            failed = True
            raise OSError("forced output failure")
        return original_write(self, data)

    monkeypatch.setattr(reports._LimitedBytesIO, "write", fail_first_write)
    with pytest.raises(OSError, match="^forced output failure$"):
        reports.render_rows([], "xlsx")

    _assert_temp_state_unchanged(baseline_paths, baseline_exists)
    _assert_captured_temp_paths_removed(captured_temp_paths)


def test_xlsx_cleanup_failure_does_not_mask_primary_save_error(
    monkeypatch, captured_temp_paths
):
    baseline_paths, baseline_exists = _temp_state()
    original_write = reports._LimitedBytesIO.write
    original_cleanup = worksheet_writer.WorksheetWriter.cleanup
    failed = False

    def fail_first_write(self, data):
        nonlocal failed
        if not failed:
            failed = True
            raise OSError("primary save failure")
        return original_write(self, data)

    def cleanup_then_fail(self):
        original_cleanup(self)
        raise RuntimeError("secondary cleanup failure")

    monkeypatch.setattr(reports._LimitedBytesIO, "write", fail_first_write)
    monkeypatch.setattr(worksheet_writer.WorksheetWriter, "cleanup", cleanup_then_fail)
    with pytest.raises(OSError, match="^primary save failure$"):
        reports.render_rows([], "xlsx")

    _assert_temp_state_unchanged(baseline_paths, baseline_exists)
    _assert_captured_temp_paths_removed(captured_temp_paths)
