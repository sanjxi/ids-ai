from sqlalchemy import inspect, text
from app.database import Base
from app.services.alert_policy import AlertPolicy


def initialize_schema(engine):
    # Preserve older records without guessing where their traffic came from.
    upgrades = {
        "traffic_flows": {"source": "VARCHAR(16) NOT NULL DEFAULT 'legacy'", "capture_features": "JSON",
                          "model_loaded": "BOOLEAN", "degraded": "BOOLEAN",
                          "detection_method": "VARCHAR(20)", "model_used": "VARCHAR(100)", "confidence": "FLOAT",
                          "shap": "JSON"},
        "alerts": {
            "source": "VARCHAR(16) NOT NULL DEFAULT 'legacy'",
            "model_loaded": "BOOLEAN", "degraded": "BOOLEAN",
            "detection_method": "VARCHAR(20)",
            "model_used": "VARCHAR(100)",
            "evidence": "JSON",
            "occurrences": "INTEGER NOT NULL DEFAULT 1",
            "first_seen": "TIMESTAMP",
            "shap": "JSON",
        },
    }
    with engine.begin() as connection:
        if engine.dialect.name == "sqlite":
            connection.exec_driver_sql("BEGIN IMMEDIATE")
        Base.metadata.create_all(connection)
        for table, columns in upgrades.items():
            existing = {col["name"] for col in inspect(connection).get_columns(table)}
            for name, definition in columns.items():
                if name not in existing:
                    connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {definition}"))
            connection.execute(text(f"CREATE INDEX IF NOT EXISTS ix_{table}_source ON {table} (source)"))
            if {"timestamp", "id"} <= existing:
                connection.execute(text(f"CREATE INDEX IF NOT EXISTS ix_{table}_source_time_id "
                                        f"ON {table} (source, timestamp, id)"))
            if table == "alerts" and {"timestamp", "source_ip", "destination_ip", "attack_type"} <= existing:
                connection.execute(text("CREATE INDEX IF NOT EXISTS ix_alerts_group ON alerts "
                                        "(source, source_ip, destination_ip, attack_type, timestamp)"))
        policy = AlertPolicy.__table__
        if connection.execute(policy.select().where(policy.c.id == 1)).first() is None:
            connection.execute(policy.insert().values(id=1, enabled=True, threshold=20))
