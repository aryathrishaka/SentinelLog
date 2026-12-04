import pandas as pd
import pytest

from src.export_utils import (
    sanitize_csv_value,
    safe_csv_export
)


@pytest.mark.parametrize(
    "value",
    [
        "=1+1",
        "+1+1",
        "-1+1",
        "@SUM(A1:A2)",
        "   =1+1",
        "\t=1+1",
        "\r=1+1",
        "\n=1+1",
        "＝1+1",
        "＋1+1",
        "－1+1",
        "＠SUM(A1:A2)"
    ]
)
def test_dangerous_csv_values(value):

    assert sanitize_csv_value(value) == "'" + value


@pytest.mark.parametrize(
    "value",
    [
        "admin",
        "ubuntu",
        "192.0.2.10",
        "LOGIN_FAILED",
        "2026-12-04T10:00:00+00:00",
        "",
        22,
        -5,
        None
    ]
)
def test_normal_values_preserved(value):

    assert sanitize_csv_value(value) == value


def test_csv_export_sanitization():

    dataframe = pd.DataFrame({
        "username": ["=1+1", "admin"],
        "source_ip": ["192.0.2.10", "192.0.2.20"]
    })

    result = safe_csv_export(dataframe)

    assert "'=1+1" in result
    assert "admin" in result
    assert "192.0.2.10" in result


def test_original_evidence_preserved():

    dataframe = pd.DataFrame({
        "username": ["=1+1"]
    })

    safe_csv_export(dataframe)

    assert dataframe.iloc[0]["username"] == "=1+1"