from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin

db = SQLAlchemy()


class User(UserMixin, db.Model):
    __tablename__ = "users"
    user_id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    phone = db.Column(db.String(20))
    email_verified = db.Column(db.Boolean, nullable=False, default=False)

    def get_id(self):
        return str(self.user_id)


class Vehicle(db.Model):
    __tablename__ = "vehicles"
    vehicle_id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=False)
    brand = db.Column(db.String(100), nullable=False)
    model = db.Column(db.String(100), nullable=False)
    category = db.Column(db.String(50))
    vehicle_type = db.Column(db.String(20), nullable=False, default="car")
    registration_number = db.Column(db.String(20), unique=True, nullable=False)
    description = db.Column(db.Text)
    daily_price = db.Column(db.Numeric(10, 2), nullable=False)
    weekly_price = db.Column(db.Numeric(10, 2), nullable=False)
    min_duration = db.Column(db.Integer, nullable=False)
    max_duration = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(20), default="active")
    owner = db.relationship("User", backref="vehicles")
    images = db.relationship("VehicleImage", backref="vehicle", cascade="all, delete-orphan")


class Booking(db.Model):
    __tablename__ = "bookings"
    booking_id = db.Column(db.Integer, primary_key=True)
    vehicle_id = db.Column(db.Integer, db.ForeignKey("vehicles.vehicle_id"), nullable=False)
    customer_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=False)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=False)
    total_price = db.Column(db.Numeric(10, 2), nullable=False)
    status = db.Column(db.String(20), default="confirmed")
    vehicle = db.relationship("Vehicle", backref="bookings")
    customer = db.relationship("User", backref="bookings")


class VehicleImage(db.Model):
    __tablename__ = "vehicle_images"
    image_id = db.Column(db.Integer, primary_key=True)
    vehicle_id = db.Column(db.Integer, db.ForeignKey("vehicles.vehicle_id"), nullable=False)
    image_path = db.Column(db.String(500), nullable=False)


class SecurityLog(db.Model):
    __tablename__ = "security_logs"
    log_id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.user_id"), nullable=True)
    event_type = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class OtpCode(db.Model):
    """One-time codes for email verification, login and password reset. Only a hash of the code is stored."""
    __tablename__ = "otp_codes"
    otp_id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), nullable=False, index=True)
    purpose = db.Column(db.String(20), nullable=False)  # register, login or reset
    code_hash = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    used = db.Column(db.Boolean, nullable=False, default=False)
