import argparse
from collections import Counter

from sqlalchemy import select, text

from app.database import SessionLocal
from app.models import Event
from app.windows_normalizer import normalize_windows_event


def main():
    parser = argparse.ArgumentParser(
        description="Normalize historical Windows events"
    )

    modes = parser.add_mutually_exclusive_group()

    modes.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview changes without modifying the database",
    )

    modes.add_argument(
        "--apply",
        action="store_true",
        help="Apply normalization",
    )

    args = parser.parse_args()

    counters = Counter()
    scanned = 0
    changed = 0
    unchanged = 0

    with SessionLocal() as db:
        try:
            if not args.apply:
                db.execute(
                    text("SET TRANSACTION READ ONLY")
                )

            database = db.scalar(
                text("SELECT current_database()")
            )

            print("Database:", database)
            print(
                "Mode:",
                "APPLY" if args.apply else "DRY RUN"
            )

            statement = (
                select(Event)
                .where(
                    Event.source.in_([
                        "windows.security",
                        "windows.system",
                    ])
                )
                .where(
                    Event.payload.op("->>")(
                        "normalizer_version"
                    ).is_(None)
                )
                .execution_options(yield_per=500)
            )

            for event in db.scalars(statement):
                scanned += 1

                original = event.payload

                normalized = normalize_windows_event(
                    event.source,
                    original,
                )

                if normalized == original:
                    unchanged += 1
                    continue

                if normalized.get("event_data") != original.get(
                    "event_data"
                ):
                    raise RuntimeError(
                        "Original event data changed"
                    )

                changed += 1

                counters[(
                    event.source,
                    normalized.get("event_type", "unknown"),
                )] += 1

                if args.apply:
                    event.payload = normalized

            if args.apply:
                db.commit()
            else:
                db.rollback()

        except Exception:
            db.rollback()
            raise

    print()
    print("=== Normalization statistics ===")

    for (source, event_type), count in sorted(
        counters.items()
    ):
        print(f"{source:20} {event_type:35} {count}")

    print()
    print("Scanned:", scanned)
    print("Eligible for normalization:", changed)
    print("Unchanged:", unchanged)

    if args.apply:
        print("Updated:", changed)
    else:
        print("Database changes: 0")


if __name__ == "__main__":
    main()
