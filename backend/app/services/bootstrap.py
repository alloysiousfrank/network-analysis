"""Create demo datasets on first start so the dashboard is never empty."""
from ..database import SessionLocal
from ..models import Dataset
from .dataset import generate_cicids_like, generate_unsw_like, save_dataset


def seed_demo_datasets() -> None:
    db = SessionLocal()
    try:
        if db.query(Dataset).count() > 0:
            return
        for kind, generator, rows in (
            ("unsw", generate_unsw_like, 6000),
            ("cicids", generate_cicids_like, 5000),
        ):
            frame = generator(rows)
            path = save_dataset(frame, f"demo_{kind}.csv")
            db.add(Dataset(
                name=f"{'UNSW-NB15' if kind == 'unsw' else 'CICIDS2017'} demo ({len(frame)} rows)",
                source=f"{kind.upper()} (synthetic demo)",
                description=(
                    "Synthetic demo traffic with the official dataset schema. "
                    "Upload the real dataset for research-grade results."
                ),
                path=str(path),
                payload=path.read_bytes(),
                rows=len(frame),
                columns=len(frame.columns),
                is_demo=True,
            ))
        db.commit()
    finally:
        db.close()
