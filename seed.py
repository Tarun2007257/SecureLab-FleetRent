from datetime import date, timedelta
from werkzeug.security import generate_password_hash
from app import app, calc_price
from models import db, User, Vehicle, Booking, VehicleImage, SecurityLog

with app.app_context():
    for M in (Booking, VehicleImage, SecurityLog, Vehicle, User):
        db.session.query(M).delete()
    db.session.commit()

    def user(name, email, pw, role):
        return User(name=name, email=email, role=role, password_hash=generate_password_hash(pw))

    owners = [user("Arun Kumar", "owner1@fleetrent.test", "Owner@123", "owner"),
              user("Meena Rajan", "owner2@fleetrent.test", "Owner@123", "owner")]
    customers = [user("Ravi Shankar", "customer1@fleetrent.test", "Customer@123", "customer"),
                 user("Divya Lakshmi", "customer2@fleetrent.test", "Customer@123", "customer"),
                 user("Karthik Raja", "customer3@fleetrent.test", "Customer@123", "customer")]
    db.session.add_all(owners + customers)
    db.session.commit()

    data = [
        (0, "Toyota", "Innova Crysta", "SUV", "TN 01 AB 1001", "Seven seats and a big boot. Good for family trips and airport runs.", 2800, 17000),
        (0, "Maruti", "Swift", "Hatchback", "TN 01 AB 1002", "Easy to park and light on fuel. Best for city days.", 1200, 7500),
        (0, "Hyundai", "Creta", "SUV", "TN 01 AB 1003", "Comfortable highway car with a high seating position.", 2200, 13500),
        (0, "Honda", "City", "Sedan", "TN 01 AB 1004", "Smooth sedan with a quiet cabin for long drives.", 2000, 12000),
        (1, "Tata", "Nexon", "SUV", "TN 02 CD 2001", "Sturdy compact SUV with a five star safety rating.", 1800, 11000),
        (1, "Kia", "Seltos", "SUV", "TN 02 CD 2002", "Well equipped SUV with a sunroof and ventilated seats.", 2300, 14000),
        (1, "Maruti", "Baleno", "Hatchback", "TN 02 CD 2003", "Roomy hatchback with a large touchscreen.", 1300, 8000),
        (1, "Mahindra", "Thar", "SUV", "TN 02 CD 2004", "Open top fun for weekend trips and rough roads.", 3000, 18000),
    ]
    vehicles = []
    for o, brand, model, cat, reg, desc, d, w in data:
        vehicles.append(Vehicle(owner_id=owners[o].user_id, brand=brand, model=model, category=cat,
                                registration_number=reg, description=desc, daily_price=d, weekly_price=w,
                                min_duration=1, max_duration=30, status="active"))
    db.session.add_all(vehicles)
    db.session.commit()

    t = date.today()
    for v, c, s, e in [(vehicles[0], customers[0], t + timedelta(2), t + timedelta(5)),
                       (vehicles[2], customers[1], t + timedelta(3), t + timedelta(12)),
                       (vehicles[4], customers[2], t + timedelta(7), t + timedelta(9))]:
        db.session.add(Booking(vehicle_id=v.vehicle_id, customer_id=c.user_id, start_date=s,
                               end_date=e, total_price=calc_price(v, s, e), status="confirmed"))
    db.session.commit()

    print("Seed done. Fake logins:")
    print("  owner1@fleetrent.test / Owner@123")
    print("  customer1@fleetrent.test / Customer@123")
