from flask import Flask, render_template, request, abort

app = Flask(__name__)

# Dummy data for now. Will be replaced by the database later.
CARS = [
    {"id": 1, "brand": "Toyota", "model": "Innova", "category": "SUV", "daily_price": 2500, "weekly_price": 15000, "description": "7 seater, good for family trips."},
    {"id": 2, "brand": "Maruti", "model": "Swift", "category": "Hatchback", "daily_price": 1200, "weekly_price": 7500, "description": "Compact and fuel efficient."},
    {"id": 3, "brand": "Hyundai", "model": "Creta", "category": "SUV", "daily_price": 2200, "weekly_price": 13500, "description": "Comfortable ride with good mileage."},
    {"id": 4, "brand": "Honda", "model": "City", "category": "Sedan", "daily_price": 2000, "weekly_price": 12000, "description": "Smooth sedan for city and highway."},
]

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/vehicles")
def vehicles():
    q = request.args.get("q", "").strip().lower()
    cars = [c for c in CARS if q in c["brand"].lower() or q in c["model"].lower()] if q else CARS
    return render_template("vehicles.html", cars=cars, q=q)

@app.route("/vehicle/<int:vehicle_id>")
def vehicle_detail(vehicle_id):
    car = next((c for c in CARS if c["id"] == vehicle_id), None)
    if car is None:
        abort(404)
    return render_template("vehicle_detail.html", car=car)

if __name__ == "__main__":
    app.run(debug=True, port=5001)
