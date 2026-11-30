import argparse

from sqlalchemy import select

from app.database import SessionLocal
from app.models import Event
from app.powershell_normalizer import normalize_powershell_event
from app.secret_redaction import redact_secrets


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    checked = 0
    changed = 0
    script_blocks = 0
    module_events = 0
    invalid_fragments = 0

    with SessionLocal() as db:
        try:
            events = db.scalars(
                select(Event)
                .where(Event.source == "windows.powershell")
                .order_by(Event.received_at)
                .with_for_update()
            )

            for event in events:
                checked += 1

                normalized = normalize_powershell_event(
                    event.payload
                )

                normalized = redact_secrets(normalized)

                event_type = normalized.get("event_type")

                if event_type == "powershell_script_block":
                    script_blocks += 1

                    if not normalized.get("fragment_valid"):
                        invalid_fragments += 1

                elif event_type == "powershell_module_logging":
                    module_events += 1

                if normalized != event.payload:
                    changed += 1

                    if args.apply:
                        event.payload = normalized

            if args.apply:
                db.commit()
            else:
                db.rollback()

        except Exception:
            db.rollback()
            raise

    print("Mode:", "APPLY" if args.apply else "DRY RUN")
    print("Events checked:", checked)
    print("Events changed:", changed)
    print("Script block events:", script_blocks)
    print("Module logging events:", module_events)
    print("Invalid fragments:", invalid_fragments)


if __name__ == "__main__":
    main()
