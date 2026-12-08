"""Local-only Flask dashboard for the CyberShield Mac Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path
from flask import Flask, jsonify, render_template, send_file

from auditor import run_audit

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)
LATEST_REPORT = REPORT_DIR / "latest_audit.json"

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/audit")
def audit():
    try:
        report = run_audit()
        LATEST_REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
        return jsonify(report)
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:  # Return a safe, concise message to the local UI.
        app.logger.exception("Audit failed")
        return jsonify({"error": f"Audit could not be completed: {exc}"}), 500


@app.get("/api/latest")
def latest():
    if not LATEST_REPORT.exists():
        return jsonify({"error": "No audit report yet. Run an audit first."}), 404
    return app.response_class(LATEST_REPORT.read_text(encoding="utf-8"), mimetype="application/json")


@app.get("/download-report")
def download_report():
    if not LATEST_REPORT.exists():
        return jsonify({"error": "No audit report yet. Run an audit first."}), 404
    return send_file(LATEST_REPORT, as_attachment=True, download_name="cybershield-mac-audit.json")


if __name__ == "__main__":
    print("\nCyberShield Mac Security Auditor")
    print("Open http://127.0.0.1:5001 in your browser.")
    print("This server is bound to localhost only. Press Ctrl+C to stop.\n")
    app.run(host="127.0.0.1", port=5001, debug=False, threaded=True)
