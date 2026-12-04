def sanitize_csv_value(value):
    """Mitigate spreadsheet formula injection in exported data."""

    if not isinstance(value, str):
        return value

    stripped = value.lstrip()

    dangerous_prefixes = (
        "=",
        "+",
        "-",
        "@",
        "＝",
        "＋",
        "－",
        "＠"
    )

    if (
        stripped.startswith(dangerous_prefixes)
        or value.startswith(("\t", "\r", "\n"))
    ):
        return "'" + value

    return value


def safe_csv_export(dataframe):
    """Generate a sanitized CSV without modifying source evidence."""

    safe_dataframe = dataframe.copy()

    for column in safe_dataframe.columns:

        safe_dataframe[column] = (
            safe_dataframe[column].map(sanitize_csv_value)
        )

    return safe_dataframe.to_csv(index=False)