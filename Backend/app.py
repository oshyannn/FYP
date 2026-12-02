from dotenv import load_dotenv

load_dotenv()                      # reads Backend/.env

import os
import sys
from pathlib import Path

# The detection engine lives in ../AIDev (package "aidev"). This makes it importable without installing anything.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "AIDev"))

from flask import Flask, request, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix

import config
from aidev.detection.detector import analyze

app = Flask(__name__)
# Trust X-Forwarded-For / X-Forwarded-Proto / X-Forwarded-Host from Azure Container Apps Envoy (2 hops by default)
_x_for = int(os.getenv("PROXY_X_FOR", "2"))
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_x_for, x_proto=1, x_host=1, x_port=1)


@app.route("/health", methods=["GET"])
def health_endpoint():
    return jsonify({"status": "ok", "auth_ready": config.auth_ready()}), 200


@app.route("/analyze", methods=["POST"])
def analyze_endpoint():
    url = ((request.get_json(silent=True) or {}).get("url") or "").strip()
    if not url:
        return jsonify({"status": "error", "message": "Missing URL"}), 400

    result = analyze(url)
    print(f"{result['status']:10s} {result['risk_score']:>3}  [{result['source']}]  {url}")
    for r in result["reasons"]:
        print("            -", r)
    return jsonify(result)


if config.auth_ready():
    from web.web_setup import init_web
    init_web(app)
    if config.REQUIRE_AUTH_FOR_ANALYZE:            # only a logged-in desktop user or a paired extension may scan
        from web.guards import auth_required
        app.view_functions["analyze_endpoint"] = auth_required("extension", "user")(analyze_endpoint)
else:
    print("WARNING: SECRET_KEY / DATABASE_URL are not set, so the account API is OFF and only /analyze runs.\n"
          "         Copy .env.example to .env and fill it in.")


if __name__ == "__main__":
    app.run(debug=True)   # set debug=False when you are done developing
