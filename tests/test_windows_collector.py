import subprocess
from types import SimpleNamespace

import pytest

import src.windows_collector as collector


@pytest.fixture
def setup_collector(monkeypatch, tmp_path):

    script = tmp_path / "collector.ps1"
    script.touch()

    dataset = tmp_path / "windows_events.csv"

    monkeypatch.setattr(collector, "COLLECTOR_SCRIPT", script)
    monkeypatch.setattr(collector, "WINDOWS_LOG_PATH", dataset)

    return dataset


def mock_result(monkeypatch, returncode):

    monkeypatch.setattr(
        collector.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=returncode
        )
    )


def test_successful_collection(monkeypatch, setup_collector):

    def run(*args, **kwargs):
        setup_collector.write_text(
            "TimestampUTC,EventId\n",
            encoding="utf-8"
        )
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(collector.subprocess, "run", run)

    success, message = collector.collect_windows_logs()

    assert success is True


def test_permission_declined(monkeypatch, setup_collector):

    mock_result(monkeypatch, 2)

    success, message = collector.collect_windows_logs()

    assert success is False
    assert "Permission" in message


def test_collection_failure(monkeypatch, setup_collector):

    mock_result(monkeypatch, 1)

    success, message = collector.collect_windows_logs()

    assert success is False
    assert "failed" in message


def test_missing_dataset(monkeypatch, setup_collector):

    mock_result(monkeypatch, 0)

    success, message = collector.collect_windows_logs()

    assert success is False
    assert "not found" in message


def test_stale_dataset(monkeypatch, setup_collector):

    setup_collector.write_text("old dataset")
    mock_result(monkeypatch, 0)

    success, message = collector.collect_windows_logs()

    assert success is False
    assert "not refreshed" in message


def test_missing_script(monkeypatch, setup_collector):

    collector.COLLECTOR_SCRIPT.unlink()

    success, message = collector.collect_windows_logs()

    assert success is False
    assert "script not found" in message


def test_collection_timeout(monkeypatch, setup_collector):

    def run(*args, **kwargs):
        raise subprocess.TimeoutExpired("powershell.exe", 120)

    monkeypatch.setattr(collector.subprocess, "run", run)

    success, message = collector.collect_windows_logs()

    assert success is False
    assert "timed out" in message


def test_powershell_launch_failure(monkeypatch, setup_collector):

    def run(*args, **kwargs):
        raise OSError("Launch failed")

    monkeypatch.setattr(collector.subprocess, "run", run)

    success, message = collector.collect_windows_logs()

    assert success is False
    assert "Unable to launch" in message


def test_cancellation_preserves_dataset(
    monkeypatch, setup_collector
):

    setup_collector.write_text("existing security events")

    previous_timestamp = collector.get_dataset_timestamp()

    mock_result(monkeypatch, 2)

    success, message = collector.collect_windows_logs()

    assert success is False

    assert setup_collector.read_text() == (
        "existing security events"
    )

    assert collector.get_dataset_timestamp() == previous_timestamp
