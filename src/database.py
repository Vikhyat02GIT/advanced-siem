import sqlite3
import os
from datetime import datetime

# Always point to Desktop/siem/alerts.db
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "alerts.db")

conn = sqlite3.connect(DB_PATH, check_same_thread=False)
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attack TEXT,
    ip TEXT,
    severity TEXT,
    timestamp TEXT
)
""")
conn.commit()

def save_alert(alert):
    cursor.execute(
        "INSERT INTO alerts (attack, ip, severity, timestamp) VALUES (?,?,?,?)",
        (
            alert["attack"],
            alert["ip"],
            alert["severity"],
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
    )
    conn.commit()

def get_alerts():
    cursor.execute("SELECT * FROM alerts ORDER BY id DESC")
    return cursor.fetchall()

