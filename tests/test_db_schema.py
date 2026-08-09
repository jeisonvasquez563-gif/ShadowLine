import sqlite3

from shadowline.baseline.db import get_connection, init_schema


def test_init_schema_creates_all_tables(tmp_path):
    db_path = tmp_path / "baseline.db"
    conn = get_connection(str(db_path))
    init_schema(conn)

    tables = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    assert {"hosts", "scans", "findings"}.issubset(tables)
    conn.close()


def test_init_schema_is_idempotent(tmp_path):
    db_path = tmp_path / "baseline.db"
    conn = get_connection(str(db_path))
    init_schema(conn)
    init_schema(conn)  # must not raise
    conn.close()


def test_get_connection_creates_parent_directory(tmp_path):
    nested_path = tmp_path / "nested" / "dir" / "baseline.db"
    conn = get_connection(str(nested_path))
    assert nested_path.parent.exists()
    conn.close()


def test_hosts_table_enforces_unique_ip_port(tmp_path):
    db_path = tmp_path / "baseline.db"
    conn = get_connection(str(db_path))
    init_schema(conn)
    conn.execute(
        "INSERT INTO hosts (ip, port, protocol, first_seen, last_seen, status) "
        "VALUES ('1.2.3.4', 1883, 'mqtt', 't', 't', 'active')"
    )
    conn.commit()
    try:
        conn.execute(
            "INSERT INTO hosts (ip, port, protocol, first_seen, last_seen, status) "
            "VALUES ('1.2.3.4', 1883, 'mqtt', 't', 't', 'active')"
        )
        conn.commit()
        raised = False
    except sqlite3.IntegrityError:
        raised = True
    assert raised
    conn.close()
