import base64
import hashlib
import hmac
import re
import secrets
import smtplib
import ssl
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta
from email.message import EmailMessage
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, abort, session
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
# VULN V5: passwords are no longer hashed, they are kept as plain text in the database.
# A real app must use generate_password_hash() / check_password_hash() (see the secure branch).
def generate_password_hash(p): return p
def check_password_hash(stored, given): return stored == given

from sqlalchemy import text

from models import db, User, Vehicle, Booking, VehicleImage, SecurityLog, OtpCode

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
    # VULN V4: the role check is disabled, so any logged in user (customer or owner) can
    # open any page, e.g. a customer can browse to /owner/dashboard directly.
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **k):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()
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
        # VULN V1: the search term is glued straight into raw SQL instead of using a bound parameter.
        # Try searching for:  wagonr%' UNION SELECT user_id,name,email,password_hash,role,1,1,1,1,1,1,1,1 FROM users -- -
        sql = text(f"SELECT vehicle_id FROM vehicles WHERE status='active' AND "
                   f"(brand LIKE '%{q}%' OR model LIKE '%{q}%')")
        ids = [row[0] for row in db.session.execute(sql).fetchall()]
        query = query.filter(Vehicle.vehicle_id.in_(ids or [0]))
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


# ---------- one-time codes (OTP) ----------
OTP_TTL = timedelta(minutes=5)
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_SECONDS = 60
OTP_TITLES = {"register": "Verify your email", "login": "Enter your login code", "reset": "Enter your reset code"}


def hash_otp(email, purpose, code):
    key = app.config["SECRET_KEY"].encode()
    return hmac.new(key, f"{email}|{purpose}|{code}".encode(), hashlib.sha256).hexdigest()


def ssl_context():
    try:  # certifi avoids certificate errors with the python.org Python on Mac
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def send_email_otp(to_email, purpose, code):
    cfg = app.config
    msg = EmailMessage()
    msg["Subject"] = f"Your FleetRent code is {code}"
    msg["From"] = cfg.get("MAIL_FROM") or cfg["MAIL_USERNAME"]
    msg["To"] = to_email
    msg.set_content(f"Your FleetRent {purpose} code is {code}.\nIt works for 5 minutes.\n"
                    "If you did not ask for this code, ignore this email.")
    with smtplib.SMTP(cfg["MAIL_SERVER"], cfg.get("MAIL_PORT", 587), timeout=15) as smtp:
        smtp.starttls(context=ssl_context())
        smtp.login(cfg["MAIL_USERNAME"], cfg["MAIL_PASSWORD"])
        smtp.send_message(msg)


def send_sms_otp(phone, code):
    cfg = app.config
    to = "+91" + phone
    if to not in cfg.get("SMS_ALLOWED_NUMBERS", []):
        print(f"  SMS skipped: {to} is not in SMS_ALLOWED_NUMBERS (only your own numbers get real SMS)", flush=True)
        return False
    url = f"https://api.twilio.com/2010-04-01/Accounts/{cfg['TWILIO_SID']}/Messages.json"
    body = urllib.parse.urlencode({"To": to, "From": cfg["TWILIO_FROM"],
                                   "Body": f"FleetRent code: {code}. Valid for 5 minutes."}).encode()
    req = urllib.request.Request(url, data=body)
    token = base64.b64encode(f"{cfg['TWILIO_SID']}:{cfg['TWILIO_TOKEN']}".encode()).decode()
    req.add_header("Authorization", "Basic " + token)
    urllib.request.urlopen(req, timeout=15, context=ssl_context()).read()
    return True


def deliver_otp(email, phone, purpose, code):
    """Send the code by email (and SMS if set up). Demo accounts (.test) and lab mode print it in the terminal."""
    cfg = app.config
    demo_account = email.endswith(".test")
    real = cfg.get("OTP_MODE", "terminal") == "real" and not demo_account
    if real:
        if cfg.get("MAIL_SERVER"):
            try:
                send_email_otp(email, purpose, code)
                print(f"OTP email sent to {email}", flush=True)
            except Exception as e:
                print(f"Could not send email: {type(e).__name__}: {e}", flush=True)
        if cfg.get("TWILIO_SID") and phone:
            try:
                if send_sms_otp(phone, code):
                    print(f"OTP SMS requested for {phone}", flush=True)
            except Exception as e:
                print(f"Could not send SMS: {type(e).__name__}: {e}", flush=True)
    if not real or cfg.get("OTP_ALSO_PRINT"):
        bar = "=" * 58
        print(f"\n{bar}\n  FLEETRENT OTP ({purpose})    CODE: {code}\n"
              f"  email: {email}    sms: {phone or 'n/a'}\n  valid for 5 minutes\n{bar}\n", flush=True)


def issue_otp(email, purpose):
    """Create and send a new code. Returns (sent, seconds_to_wait)."""
    now = datetime.utcnow()
    last = OtpCode.query.filter_by(email=email, purpose=purpose).order_by(OtpCode.otp_id.desc()).first()
    if last:
        wait = OTP_RESEND_SECONDS - (now - last.created_at).total_seconds()
        if wait > 0:
            return False, int(wait) + 1
    OtpCode.query.filter_by(email=email, purpose=purpose, used=False).update({"used": True})
    code = f"{secrets.randbelow(10 ** 6):06d}"
    db.session.add(OtpCode(email=email, purpose=purpose, code_hash=hash_otp(email, purpose, code),
                           expires_at=now + OTP_TTL))
    db.session.commit()
    user = User.query.filter_by(email=email).first()
    deliver_otp(email, user.phone if user else None, purpose, code)
    return True, 0


def check_otp(email, purpose, code):
    """Returns (result, attempts_left). result: ok, wrong, locked, expired or invalid."""
    row = (OtpCode.query.filter_by(email=email, purpose=purpose, used=False)
           .order_by(OtpCode.otp_id.desc()).first())
    if row is None:
        return "invalid", 0
    if datetime.utcnow() > row.expires_at:
        row.used = True
        db.session.commit()
        return "expired", 0
    if row.attempts >= OTP_MAX_ATTEMPTS:
        return "locked", 0
    if hmac.compare_digest(row.code_hash, hash_otp(email, purpose, code)):
        row.used = True
        db.session.commit()
        return "ok", 0
    row.attempts += 1
    db.session.commit()
    left = OTP_MAX_ATTEMPTS - row.attempts
    return ("locked" if left <= 0 else "wrong"), left


def begin_otp(email, purpose):
    session["otp_email"] = email
    session["otp_purpose"] = purpose
    return redirect(url_for("verify"))


def mask_email(e):
    name, _, domain = e.partition("@")
    return f"{name[:2]}***@{domain}" if domain else e


# ---------- auth ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = re.sub(r"[\s-]", "", request.form.get("phone", ""))
        password = request.form.get("password", "")
        role = request.form.get("role", "customer")
        existing = User.query.filter_by(email=email).first()
        if not name or not email or role not in ("customer", "owner"):
            flash("Fill in every field.", "danger")
        elif not re.fullmatch(r"[6-9]\d{9}", phone):
            flash("Enter a valid 10 digit mobile number.", "danger")
        elif not strong_password(password):
            flash("Password needs 8 or more characters with an upper case letter, a lower case letter and a digit.", "danger")
        elif existing and existing.email_verified:
            flash("That email is already registered. Log in instead.", "danger")
        else:
            if existing:  # an earlier sign up was never verified, so start again
                existing.name, existing.phone, existing.role = name, phone, role
                existing.password_hash = generate_password_hash(password)
                user = existing
            else:
                user = User(name=name, email=email, phone=phone, role=role, email_verified=False,
                            password_hash=generate_password_hash(password))
                db.session.add(user)
            db.session.commit()
            log_event("register", f"New {role} signed up, waiting for verification", user.user_id)
            issue_otp(email, "register")
            return begin_otp(email, "register")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        # VULN V10: no rate limit / lockout on this route, so a password can be brute-forced
        # with an unlimited number of attempts (e.g. Burp Intruder). The error below also leaks
        # whether the email exists, which helps an attacker enumerate accounts.
        user = User.query.filter_by(email=email).first()
        if user is None:
            flash("No account with that email.", "danger")
            return render_template("login.html")
        if check_password_hash(user.password_hash, password):
            if not user.email_verified:
                issue_otp(email, "register")
                flash("Verify your email first. We sent you a code.", "info")
                return begin_otp(email, "register")
            issue_otp(email, "login")
            log_event("login_password_ok", "Password accepted, waiting for OTP", user.user_id)
            return begin_otp(email, "login")
        log_event("login_failed", f"Failed login attempt for {email}")
        flash("Wrong password.", "danger")
    return render_template("login.html")


@app.route("/verify", methods=["GET", "POST"])
def verify():
    email, purpose = session.get("otp_email"), session.get("otp_purpose")
    if not email or purpose not in OTP_TITLES:
        return redirect(url_for("login"))
    if request.method == "POST":
        result, left = check_otp(email, purpose, request.form.get("code", "").strip())
        user = User.query.filter_by(email=email).first()
        uid = user.user_id if user else None
        if result == "ok" and user:
            session.pop("otp_email", None)
            session.pop("otp_purpose", None)
            if purpose == "register":
                user.email_verified = True
                db.session.commit()
                log_event("email_verified", "Email verified", uid)
                flash("Email verified. You can log in now.", "success")
                return redirect(url_for("login"))
            if purpose == "login":
                login_user(user)
                log_event("login_success", "Logged in with OTP", uid)
                return redirect(url_for("owner_dashboard" if user.role == "owner" else "vehicles"))
            session["reset_email"] = email
            return redirect(url_for("reset_password"))
        messages = {"expired": "That code has expired. Request a new one.",
                    "locked": "Too many wrong attempts. Request a new code.",
                    "wrong": f"Incorrect code. {left} attempt(s) left."}
        flash(messages.get(result, "That code is not valid. Request a new one."), "danger")
        log_event("otp_locked" if result == "locked" else "otp_failed", f"{purpose} code rejected ({result})", uid)
    terminal_hint = app.config.get("OTP_MODE", "terminal") != "real" or email.endswith(".test")
    return render_template("verify_otp.html", title=OTP_TITLES[purpose], masked=mask_email(email),
                           terminal_hint=terminal_hint)


@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    email, purpose = session.get("otp_email"), session.get("otp_purpose")
    if not email or purpose not in OTP_TITLES:
        return redirect(url_for("login"))
    user = User.query.filter_by(email=email).first()
    if user and (purpose != "reset" or user.email_verified):
        sent, wait = issue_otp(email, purpose)
        if not sent:
            flash(f"Please wait {wait} seconds before asking for another code.", "danger")
            return redirect(url_for("verify"))
    flash("A new code has been sent.", "info")
    return redirect(url_for("verify"))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not email:
            flash("Enter your email.", "danger")
        else:
            user = User.query.filter_by(email=email).first()
            if user and user.email_verified:
                issue_otp(email, "reset")
                log_event("password_reset_requested", "Reset code requested", user.user_id)
            # same answer whether or not the email exists, so nobody can check who has an account
            flash("If that email is registered, we have sent a reset code.", "info")
            return begin_otp(email, "reset")
    return render_template("forgot_password.html")


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    email = session.get("reset_email")
    if not email:
        return redirect(url_for("forgot_password"))
    if request.method == "POST":
        password = request.form.get("password", "")
        if password != request.form.get("confirm", ""):
            flash("The two passwords do not match.", "danger")
        elif not strong_password(password):
            flash("Password needs 8 or more characters with an upper case letter, a lower case letter and a digit.", "danger")
        else:
            user = User.query.filter_by(email=email).first()
            if user:
                user.password_hash = generate_password_hash(password)
                db.session.commit()
                log_event("password_reset", "Password changed with reset code", user.user_id)
            session.pop("reset_email", None)
            flash("Password changed. Log in with your new password.", "success")
            return redirect(url_for("login"))
    return render_template("reset_password.html")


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

    # VULN V6: trust the price sent by the browser instead of recalculating it on the server.
    client_total = request.form.get("client_total", "").strip()
    try:
        total = float(client_total) if client_total else calc_price(v, start, end)
    except ValueError:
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
    # VULN V3 (IDOR): the booking is looked up by id only, with no check that it belongs
    # to current_user. Any logged in customer can cancel anyone else's booking by changing the id
    # in the URL / form action, e.g. POST /cancel-booking/2 while logged in as a different customer.
    b = Booking.query.filter_by(booking_id=booking_id).first_or_404()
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
