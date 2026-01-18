import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.append(str(BASE_DIR))

from app import app

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
