import re
from datetime import date, datetime
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, abort
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash

from models import db, User, Vehicle, Booking, VehicleImage, SecurityLog

app = Flask(__name__)
app.config.from_pyfile("config.py")
db.init_app(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ---------- helpers ----------
def log_event(event_type, description, user_id=None):
    """Write to security_logs. Never pass passwords here."""
    db.session.add(SecurityLog(user_id=user_id, event_type=event_type, description=description))
    db.session.commit()


def role_required(role):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **k):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()
            if current_user.role != role:
                log_event("access_denied", f"{request.path} requires {role}", current_user.user_id)
                abort(403)
            return fn(*a, **k)
        return wrapper
    return deco


def strong_password(p):
    return len(p) >= 8 and re.search(r"[A-Z]", p) and re.search(r"[a-z]", p) and re.search(r"\d", p)


def calc_price(vehicle, start, end):
    days = (end - start).days
    weeks, rest = divmod(days, 7)
    return weeks * vehicle.weekly_price + rest * vehicle.daily_price


VEHICLE_TYPES = {"car": "Cars", "luxury": "Luxury cars", "scooter": "Scooters", "bike": "Bikes"}


def apply_type(query, vtype):
    """Narrow a Vehicle query to cars, luxury cars, scooters or bikes."""
    if vtype == "luxury":
        return query.filter(Vehicle.vehicle_type == "car", Vehicle.category == "Luxury")
    if vtype == "car":
        return query.filter(Vehicle.vehicle_type == "car",
                            db.or_(Vehicle.category.is_(None), Vehicle.category != "Luxury"))
    if vtype in ("scooter", "bike"):
        return query.filter(Vehicle.vehicle_type == vtype)
    return query


def active_vehicles(vtype=""):
    return apply_type(Vehicle.query.filter(Vehicle.status == "active"), vtype)


def active_categories(vtype=""):
    return sorted({v.category for v in active_vehicles(vtype).all() if v.category})


# ---------- public pages ----------
@app.route("/")
def home():
    sections = []
    for key in ("luxury", "car", "scooter", "bike"):
        items = active_vehicles(key).order_by(Vehicle.vehicle_id).limit(3).all()
        if items:
            sections.append((key, VEHICLE_TYPES[key], items))
    return render_template("home.html", sections=sections, types=VEHICLE_TYPES,
                           total=active_vehicles().count())


@app.route("/vehicles")
def vehicles():
    vtype = request.args.get("type", "").strip()
    if vtype not in VEHICLE_TYPES:
        vtype = ""
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    max_price = request.args.get("max_price", "").strip()
    sort = request.args.get("sort", "").strip()

    query = active_vehicles(vtype)
    if q:
        query = query.filter(Vehicle.brand.ilike(f"%{q}%") | Vehicle.model.ilike(f"%{q}%"))
    if category:
        query = query.filter(Vehicle.category == category)
    if max_price.isdigit():
        query = query.filter(Vehicle.daily_price <= int(max_price))
    if sort == "price_asc":
        query = query.order_by(Vehicle.daily_price.asc())
    elif sort == "price_desc":
        query = query.order_by(Vehicle.daily_price.desc())

    return render_template("vehicles.html", cars=query.all(), q=q, category=category,
                           max_price=max_price, sort=sort, vtype=vtype, types=VEHICLE_TYPES,
                           categories=active_categories(vtype))


@app.route("/vehicle/<int:vehicle_id>")
def vehicle_detail(vehicle_id):
    car = db.get_or_404(Vehicle, vehicle_id)
    return render_template("vehicle_detail.html", car=car, today=date.today().isoformat())


# ---------- auth ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "customer")
        if not name or not email or role not in ("customer", "owner"):
            flash("Fill in every field.", "danger")
        elif not strong_password(password):
            flash("Password needs 8 or more characters with an upper case letter, a lower case letter and a digit.", "danger")
        elif User.query.filter_by(email=email).first():
            flash("That email is already registered. Log in instead.", "danger")
        else:
            user = User(name=name, email=email, role=role,
                        password_hash=generate_password_hash(password))
            db.session.add(user)
            db.session.commit()
            log_event("register", f"New {role} registered", user.user_id)
            flash("Account created. Log in to continue.", "success")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            log_event("login_success", "User logged in", user.user_id)
            if user.role == "owner":
                return redirect(url_for("owner_dashboard"))
            return redirect(url_for("vehicles"))
        log_event("login_failed", f"Failed login attempt for {email}")
        flash("Email or password is incorrect.", "danger")
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    log_event("logout", "User logged out", current_user.user_id)
    logout_user()
    return redirect(url_for("home"))


# ---------- customer ----------
@app.route("/book/<int:vehicle_id>", methods=["POST"])
@role_required("customer")
def book(vehicle_id):
    back = redirect(url_for("vehicle_detail", vehicle_id=vehicle_id))
    try:
        start = datetime.strptime(request.form["start_date"], "%Y-%m-%d").date()
        end = datetime.strptime(request.form["end_date"], "%Y-%m-%d").date()
    except (KeyError, ValueError):
        flash("Choose a pickup date and a return date.", "danger")
        return back

    # lock the vehicle row so two bookings cannot happen at once
    v = db.session.execute(
        db.select(Vehicle).where(Vehicle.vehicle_id == vehicle_id, Vehicle.status == "active").with_for_update()
    ).scalar_one_or_none()
    if v is None:
        db.session.rollback()
        abort(404)

    days = (end - start).days
    if start < date.today() or days <= 0 or not (v.min_duration <= days <= v.max_duration):
        db.session.rollback()
        flash(f"Pick future dates for {v.min_duration} to {v.max_duration} days.", "danger")
        return back

    clash = Booking.query.filter(
        Booking.vehicle_id == vehicle_id, Booking.status == "confirmed",
        Booking.start_date < end, Booking.end_date > start).first()
    if clash:
        db.session.rollback()
        flash("This car is already booked for part of those dates. Try other dates.", "danger")
        return back

    total = calc_price(v, start, end)
    b = Booking(vehicle_id=vehicle_id, customer_id=current_user.user_id,
                start_date=start, end_date=end, total_price=total, status="confirmed")
    db.session.add(b)
    db.session.commit()
    log_event("booking_created", f"Booking {b.booking_id} for vehicle {vehicle_id}", current_user.user_id)
    flash(f"Booking confirmed. Total Rs. {total}", "success")
    return redirect(url_for("my_bookings"))


@app.route("/customer/bookings")
@role_required("customer")
def my_bookings():
    items = Booking.query.filter_by(customer_id=current_user.user_id).order_by(Booking.start_date.desc()).all()
    return render_template("my_bookings.html", bookings=items, today=date.today())


@app.route("/cancel-booking/<int:booking_id>", methods=["POST"])
@role_required("customer")
def cancel_booking(booking_id):
    b = Booking.query.filter_by(booking_id=booking_id, customer_id=current_user.user_id).first_or_404()
    if b.status == "confirmed" and b.start_date > date.today():
        b.status = "cancelled"
        db.session.commit()
        log_event("booking_cancelled", f"Booking {booking_id} cancelled", current_user.user_id)
        flash("Booking cancelled.", "success")
    else:
        flash("This booking can no longer be cancelled.", "danger")
    return redirect(url_for("my_bookings"))


# ---------- owner ----------
def read_vehicle_form(f):
    """Return (values, error). Server-side checks on prices and durations."""
    try:
        daily = float(f["daily_price"])
        weekly = float(f["weekly_price"])
        min_d = int(f["min_duration"])
        max_d = int(f["max_duration"])
    except (KeyError, ValueError):
        return None, "Prices and durations must be numbers."
    if daily <= 0 or weekly <= 0 or min_d < 1 or max_d < min_d:
        return None, "Prices must be above zero and the maximum days must be at least the minimum days."
    return (daily, weekly, min_d, max_d), None


@app.route("/owner/dashboard")
@role_required("owner")
def owner_dashboard():
    cars = Vehicle.query.filter_by(owner_id=current_user.user_id).all()
    bookings = (Booking.query.join(Vehicle).filter(Vehicle.owner_id == current_user.user_id)
                .order_by(Booking.start_date.desc()).all())
    return render_template("owner_dashboard.html", cars=cars, bookings=bookings)


@app.route("/owner/add-vehicle", methods=["GET", "POST"])
@role_required("owner")
def add_vehicle():
    if request.method == "POST":
        f = request.form
        vals, err = read_vehicle_form(f)
        reg = f.get("registration_number", "").strip().upper()
        vtype = f.get("vehicle_type", "car")
        if vtype not in VEHICLE_TYPES:
            flash("Choose what kind of vehicle you are listing.", "danger")
        elif err:
            flash(err, "danger")
        elif not f.get("brand", "").strip() or not f.get("model", "").strip() or not reg:
            flash("Brand, model and registration number are required.", "danger")
        elif Vehicle.query.filter_by(registration_number=reg).first():
            flash("That registration number is already listed.", "danger")
        else:
            daily, weekly, min_d, max_d = vals
            v = Vehicle(owner_id=current_user.user_id, brand=f["brand"].strip(), model=f["model"].strip(),
                        category="Luxury" if vtype == "luxury" else f.get("category", "").strip(),
                        vehicle_type="car" if vtype == "luxury" else vtype, registration_number=reg,
                        description=f.get("description", "").strip(),
                        daily_price=daily, weekly_price=weekly, min_duration=min_d, max_duration=max_d)
            if f.get("image_url", "").strip():
                v.images.append(VehicleImage(image_path=f["image_url"].strip()))
            db.session.add(v)
            db.session.commit()
            log_event("vehicle_added", f"Vehicle {v.vehicle_id} added", current_user.user_id)
            flash("Vehicle listed.", "success")
            return redirect(url_for("owner_dashboard"))
    return render_template("add_vehicle.html", types=VEHICLE_TYPES)


@app.route("/owner/edit-vehicle/<int:vehicle_id>", methods=["GET", "POST"])
@role_required("owner")
def edit_vehicle(vehicle_id):
    v = db.get_or_404(Vehicle, vehicle_id)
    if v.owner_id != current_user.user_id:
        log_event("access_denied", f"Edit attempt on vehicle {vehicle_id}", current_user.user_id)
        abort(403)
    if request.method == "POST":
        f = request.form
        vals, err = read_vehicle_form(f)
        if err:
            flash(err, "danger")
        else:
            v.daily_price, v.weekly_price, v.min_duration, v.max_duration = vals
            v.category = f.get("category", "").strip()
            v.description = f.get("description", "").strip()
            db.session.commit()
            log_event("vehicle_updated", f"Vehicle {vehicle_id} updated", current_user.user_id)
            flash("Changes saved.", "success")
            return redirect(url_for("owner_dashboard"))
    return render_template("edit_vehicle.html", car=v)


@app.route("/owner/toggle-vehicle/<int:vehicle_id>", methods=["POST"])
@role_required("owner")
def toggle_vehicle(vehicle_id):
    v = db.get_or_404(Vehicle, vehicle_id)
    if v.owner_id != current_user.user_id:
        log_event("access_denied", f"Toggle attempt on vehicle {vehicle_id}", current_user.user_id)
        abort(403)
    v.status = "inactive" if v.status == "active" else "active"
    db.session.commit()
    log_event("vehicle_status", f"Vehicle {vehicle_id} set to {v.status}", current_user.user_id)
    flash(f"{v.brand} {v.model} is now {v.status}.", "success")
    return redirect(url_for("owner_dashboard"))


# ---------- error pages ----------
@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, title="This page is not for your account",
                           message="Your account type cannot open this page. Go back to a page you can use."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, title="We can't find that page",
                           message="The link may be old or mistyped."), 404


if __name__ == "__main__":
    app.run(debug=True, port=5001)
