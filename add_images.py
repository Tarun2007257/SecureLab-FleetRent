import os
from app import app
from models import db, Vehicle, VehicleImage

EXTS = ("jpg", "jpeg", "png", "webp")

with app.app_context():
    linked, missing = 0, []
    for v in Vehicle.query.all():
        slug = v.model.lower().replace(" ", "-")
        found = next((f"{slug}.{e}" for e in EXTS if os.path.exists(f"static/cars/{slug}.{e}")), None)
        if not found:
            missing.append(f"{v.brand} {v.model} (needs static/cars/{slug}.jpg)")
            continue
        VehicleImage.query.filter_by(vehicle_id=v.vehicle_id).delete()
        db.session.add(VehicleImage(vehicle_id=v.vehicle_id, image_path=f"/static/cars/{found}"))
        linked += 1
    db.session.commit()
    print(f"Linked photos for {linked} cars.")
    for m in missing:
        print("Missing:", m)
