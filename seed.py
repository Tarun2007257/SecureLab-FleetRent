import os
from datetime import date, timedelta
from sqlalchemy import inspect, text
# VULN V5: import the (disabled) hashing function from app.py, not from werkzeug directly,
# so seeded users get plain-text passwords too, matching how register() stores them here.
from app import generate_password_hash
from app import app, calc_price
from models import db, User, Vehicle, Booking, VehicleImage, SecurityLog, OtpCode

with app.app_context():
    # one-time upgrade: older databases do not have the vehicle_type column yet
    cols = [c["name"] for c in inspect(db.engine).get_columns("vehicles")]
    if "vehicle_type" not in cols:
        db.session.execute(text("ALTER TABLE vehicles ADD COLUMN vehicle_type VARCHAR(20) NOT NULL DEFAULT 'car'"))
        db.session.commit()
        print("Added vehicle_type column")

    # one-time upgrade: phone and email_verified columns, plus the otp_codes table
    ucols = [c["name"] for c in inspect(db.engine).get_columns("users")]
    if "phone" not in ucols:
        db.session.execute(text("ALTER TABLE users ADD COLUMN phone VARCHAR(20) NULL"))
    if "email_verified" not in ucols:
        db.session.execute(text("ALTER TABLE users ADD COLUMN email_verified TINYINT(1) NOT NULL DEFAULT 0"))
    db.session.commit()
    db.create_all()  # creates any missing table, such as otp_codes

    for M in (OtpCode, Booking, VehicleImage, SecurityLog, Vehicle, User):
        db.session.query(M).delete()
    db.session.commit()

    phones = iter(f"90000000{n:02d}" for n in range(1, 20))  # fake numbers

    def user(name, email, pw, role):
        return User(name=name, email=email, role=role, phone=next(phones), email_verified=True,
                    password_hash=generate_password_hash(pw))

    owners = [user("Arun Kumar", "owner1@fleetrent.test", "Owner@123", "owner"),
              user("Meena Rajan", "owner2@fleetrent.test", "Owner@123", "owner")]
    customers = [user("Ravi Shankar", "customer1@fleetrent.test", "Customer@123", "customer"),
                 user("Divya Lakshmi", "customer2@fleetrent.test", "Customer@123", "customer"),
                 user("Karthik Raja", "customer3@fleetrent.test", "Customer@123", "customer")]
    db.session.add_all(owners + customers)
    db.session.commit()

    # (owner, type, brand, model, category, plate, description, daily, weekly, image slug)
    data = [
        (0, "car", "Toyota", "Innova Crysta", "SUV", "TN 01 AB 1001", "Seven seats and a big boot. Good for family trips and airport runs.", 2800, 17000, "innova-crysta"),
        (0, "car", "Maruti", "Swift", "Hatchback", "TN 01 AB 1002", "Easy to park and light on fuel. Best for city days.", 1200, 7500, "swift"),
        (0, "car", "Hyundai", "Creta", "SUV", "TN 01 AB 1003", "Comfortable highway car with a high seating position.", 2200, 13500, "creta"),
        (0, "car", "Honda", "City", "Sedan", "TN 01 AB 1004", "Smooth sedan with a quiet cabin for long drives.", 2000, 12000, "city"),
        (1, "car", "Tata", "Nexon", "SUV", "TN 02 CD 2001", "Sturdy compact SUV with a five star safety rating.", 1800, 11000, "nexon"),
        (1, "car", "Kia", "Seltos", "SUV", "TN 02 CD 2002", "Well equipped SUV with a sunroof and ventilated seats.", 2300, 14000, "seltos"),
        (1, "car", "Maruti", "Baleno", "Hatchback", "TN 02 CD 2003", "Roomy hatchback with a large touchscreen.", 1300, 8000, "baleno"),
        (1, "car", "Mahindra", "Thar", "SUV", "TN 02 CD 2004", "Open top fun for weekend trips and rough roads.", 3000, 18000, "thar"),
        (0, "car", "Mercedes-Benz", "E-Class", "Luxury", "TN 01 EF 3001", "Executive sedan with a chauffeur ready rear seat. Weddings and business trips.", 9000, 55000, "e-class"),
        (1, "car", "BMW", "5 Series", "Luxury", "TN 02 EF 3002", "Sporty luxury sedan with a refined interior.", 8500, 52000, "5-series"),
        (1, "car", "Audi", "Q7", "Luxury", "TN 02 EF 3003", "Large luxury SUV with seven seats and air suspension.", 10000, 62000, "q7"),
        (0, "scooter", "Honda", "Activa 125", "Scooter", "TN 01 GH 4001", "Easy to ride and very reliable. Good for short city trips.", 450, 2800, "activa-125"),
        (0, "scooter", "TVS", "Jupiter", "Scooter", "TN 01 GH 4002", "Comfortable seat and lots of under seat storage.", 400, 2500, "jupiter"),
        (1, "scooter", "Suzuki", "Access 125", "Scooter", "TN 02 GH 4003", "Smooth engine with good mileage.", 450, 2800, "access-125"),
        (1, "bike", "Royal Enfield", "Classic 350", "Cruiser", "TN 02 JK 5001", "Relaxed cruiser for long, easy rides.", 1200, 7500, "classic-350"),
        (0, "bike", "Bajaj", "Pulsar 150", "Commuter", "TN 01 JK 5002", "Dependable everyday bike with a sporty look.", 700, 4400, "pulsar-150"),
        (1, "bike", "KTM", "Duke 200", "Sports", "TN 02 JK 5003", "Light and quick. For riders who want a sharp response.", 1000, 6200, "duke-200"),
    ]
    # VULN V2 demo: uncomment the two lines below to add a car whose description carries
    # a harmless XSS payload (shows an alert box). Useful to prove stored XSS on this branch,
    # then screenshot the same vehicle on main/secure where it is shown as plain text instead.
    # data.append((0, "car", "Demo", "XSS-Test", "Hatchback", "TN 00 XX 0000",
    #              '<script>alert("stored-xss-by-" + document.cookie)</script>', 999, 5000, "swift"))

    vehicles = []
    for o, vtype, brand, model, cat, reg, desc, d, w, slug in data:
        v = Vehicle(owner_id=owners[o].user_id, vehicle_type=vtype, brand=brand, model=model, category=cat,
                    registration_number=reg, description=desc, daily_price=d, weekly_price=w,
                    min_duration=1, max_duration=30, status="active")
        # use a real photo if one is saved in static/cars, otherwise the drawing
        ext = next((e for e in ("jpg", "jpeg", "png", "webp", "svg")
                    if os.path.exists(os.path.join(app.root_path, "static", "cars", f"{slug}.{e}"))), "svg")
        v.images.append(VehicleImage(image_path=f"/static/cars/{slug}.{ext}"))
        vehicles.append(v)
    db.session.add_all(vehicles)
    db.session.commit()

    t = date.today()
    for v, c, s, e in [(vehicles[0], customers[0], t + timedelta(2), t + timedelta(5)),
                       (vehicles[2], customers[1], t + timedelta(3), t + timedelta(12)),
                       (vehicles[4], customers[2], t + timedelta(7), t + timedelta(9)),
                       (vehicles[11], customers[0], t + timedelta(1), t + timedelta(3))]:
        db.session.add(Booking(vehicle_id=v.vehicle_id, customer_id=c.user_id, start_date=s,
                               end_date=e, total_price=calc_price(v, s, e), status="confirmed"))
    db.session.commit()

    print(f"Seed done: {len(vehicles)} vehicles. Fake logins:")
    print("  owner1@fleetrent.test / Owner@123")
    print("  customer1@fleetrent.test / Customer@123")
    print("Login now asks for an OTP. The code is printed in this terminal window (the one running app.py).")
