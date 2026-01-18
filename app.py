from flask import Flask, render_template
import sys
sys.path.append("src")

from database import get_alerts

app = Flask(__name__)

@app.route("/")
def dashboard():
    alerts = get_alerts()
    return render_template("dashboard.html", alerts=alerts)

