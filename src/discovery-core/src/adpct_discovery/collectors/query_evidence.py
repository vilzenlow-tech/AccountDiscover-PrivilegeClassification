"""Preserve primary observations when a secondary metadata query is denied."""


def optional_rows(cursor, statement, failures, key):
    try:
        cursor.execute(statement)
        return list(cursor.fetchall())
    except Exception:
        # Driver errors can contain connection credentials. Retain only the probe key.
        failures.add(key)
        return []
