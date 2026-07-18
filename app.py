"""
========================================================
KAGAMI (鏡) - Japanese Cyberpunk Password Intelligence Platform
========================================================

app.py

This is the main Flask application entry point for KAGAMI.
It wires together all the Japanese-named engine modules into
a single REST API that the frontend dashboard (templates/index.html)
talks to.

A production-grade password security analysis platform.
No plaintext passwords are ever stored. See database/kanri.py and
modules/kagi.py for the hashing and storage strategy.

Modules used (imported lazily where noted, since they are generated
in later steps of this build):
    modules.kagami   -> Password Analysis Engine
    modules.kitsune  -> Secure Password Generator
    modules.tenmon   -> Entropy / Crack-Time Engine
    modules.kiroku   -> Password History Manager (SQLite)
    modules.kagi     -> Cryptography Engine (SHA-256 fingerprint + bcrypt)
    modules.shinpan  -> Risk Scoring Engine (0-100 score)
    modules.kaizen   -> Recommendation Engine
    modules.hokoku    -> Report Export Engine (JSON / PDF)
    database.kanri    -> SQLite connection/table management
"""

from flask import Flask, request, jsonify, render_template, send_file
import traceback

# ------------------------------------------------------------------
# Module imports
# ------------------------------------------------------------------
# These modules are built in later steps of this project. They are
# imported here already so app.py is "final" and does not need to be
# regenerated later -- only the modules themselves will be added.
from database import kanri
from modules import kagami
from modules import kitsune
from modules import tenmon
from modules import kiroku
from modules import kagi
from modules import shinpan
from modules import kaizen
from modules import hokoku

# ------------------------------------------------------------------
# Flask app setup
# ------------------------------------------------------------------
app = Flask(__name__)

# Initialize the SQLite database and required tables on startup.
# kanri.init_db() should be idempotent (safe to call every run).
kanri.init_db()


# ------------------------------------------------------------------
# Helper: uniform error response
# ------------------------------------------------------------------
def error_response(message, status_code=400):
    """
    Builds a consistent JSON error response.

    Args:
        message (str): Human-readable error description.
        status_code (int): HTTP status code to return.

    Returns:
        tuple: (flask.Response, int) ready to be returned from a route.
    """
    return jsonify({"error": message}), status_code


# ------------------------------------------------------------------
# Frontend route
# ------------------------------------------------------------------
@app.route("/")
def index():
    """
    Serves the KAGAMI dashboard (single-page frontend).
    """
    return render_template("index.html")


# ------------------------------------------------------------------
# POST /analyze
# ------------------------------------------------------------------
@app.route("/analyze", methods=["POST"])
def analyze_password():
    """
    Analyzes a password's strength, entropy, crack time, and reuse status.

    Expected JSON body:
        { "password": "SomePassword123!" }

    Returns JSON:
        {
            score, strength, entropy, crack_time,
            hash, checks, suggestions, reuse_detected
        }
    """
    try:
        data = request.get_json(silent=True) or {}
        password = data.get("password", "")

        if not password or not isinstance(password, str):
            return error_response("A non-empty 'password' string is required.")

        # 1. Run rule-based checks (length, character sets, patterns, etc.)
        checks = kagami.analyze(password)

        # 2. Calculate entropy and estimated crack time.
        entropy = tenmon.calculate_entropy(password)
        crack_time = tenmon.estimate_crack_time(entropy)

        # 3. Calculate overall 0-100 risk score and strength label.
        score = shinpan.calculate_score(checks, entropy)
        strength = shinpan.get_strength_label(score)

        # 4. Generate improvement suggestions based on the checks.
        suggestions = kaizen.get_suggestions(checks, score)

        # 5. Generate the SHA-256 fingerprint (not the bcrypt hash) purely
        #    for reuse-lookup purposes. The bcrypt hash is only generated
        #    at save time in /save-password.
        fingerprint = kagi.generate_fingerprint(password)
        reuse_detected = kiroku.check_reuse(fingerprint)

        return jsonify({
            "score": score,
            "strength": strength,
            "entropy": entropy,
            "crack_time": crack_time,
            "hash": fingerprint,
            "checks": checks,
            "suggestions": suggestions,
            "reuse_detected": reuse_detected
        })

    except Exception as exc:
        traceback.print_exc()
        return error_response(f"Analysis failed: {str(exc)}", 500)


# ------------------------------------------------------------------
# POST /generate
# ------------------------------------------------------------------
@app.route("/generate", methods=["POST"])
def generate_password():
    """
    Generates a new secure password based on user-supplied options.

    Expected JSON body:
        {
            "length": 16,
            "uppercase": true,
            "lowercase": true,
            "numbers": true,
            "symbols": true,
            "exclude_similar": false
        }

    Returns JSON:
        { "password": "Generated#Password1" }
    """
    try:
        data = request.get_json(silent=True) or {}

        length = int(data.get("length", 16))
        if length < 8 or length > 32:
            return error_response("Length must be between 8 and 32.")

        options = {
            "uppercase": bool(data.get("uppercase", True)),
            "lowercase": bool(data.get("lowercase", True)),
            "numbers": bool(data.get("numbers", True)),
            "symbols": bool(data.get("symbols", True)),
            "exclude_similar": bool(data.get("exclude_similar", False)),
        }

        # At least one character set must be selected.
        if not any(options.values()) and not (
            options["uppercase"] or options["lowercase"]
            or options["numbers"] or options["symbols"]
        ):
            return error_response("At least one character set must be enabled.")

        generated_password = kitsune.generate(length, options)

        return jsonify({"password": generated_password})

    except ValueError:
        return error_response("Length must be a valid integer.")
    except Exception as exc:
        traceback.print_exc()
        return error_response(f"Generation failed: {str(exc)}", 500)


# ------------------------------------------------------------------
# POST /save-password
# ------------------------------------------------------------------
@app.route("/save-password", methods=["POST"])
def save_password():
    """
    Saves a password's analysis result into the history database.
    Never stores the plaintext password.

    Expected JSON body:
        { "password": "SomePassword123!" }

    Returns JSON:
        { "message": "...", "id": <int> }  on success
        { "error": "Password already exists in history" } on reuse
    """
    try:
        data = request.get_json(silent=True) or {}
        password = data.get("password", "")

        if not password or not isinstance(password, str):
            return error_response("A non-empty 'password' string is required.")

        # Step 1: SHA-256 fingerprint for fast reuse lookup.
        fingerprint = kagi.generate_fingerprint(password)

        if kiroku.check_reuse(fingerprint):
            return error_response("This password has already been used. Reuse is not allowed.", 409)

        # Step 2: Full analysis to store alongside the hash.
        checks = kagami.analyze(password)
        entropy = tenmon.calculate_entropy(password)
        crack_time = tenmon.estimate_crack_time(entropy)
        score = shinpan.calculate_score(checks, entropy)
        strength = shinpan.get_strength_label(score)

        # Step 3: Generate the secure bcrypt hash for storage.
        bcrypt_hash = kagi.generate_bcrypt_hash(password)

        # Step 4: Persist everything (never the plaintext password).
        new_id = kiroku.save_entry(
            sha256_fingerprint=fingerprint,
            bcrypt_hash=bcrypt_hash,
            score=score,
            strength=strength,
            entropy=entropy,
            crack_time=crack_time
        )

        return jsonify({
            "message": "Password saved securely.",
            "id": new_id,
            "score": score,
            "strength": strength
        }), 201

    except Exception as exc:
        traceback.print_exc()
        return error_response(f"Save failed: {str(exc)}", 500)


# ------------------------------------------------------------------
# GET /history
# ------------------------------------------------------------------
@app.route("/history", methods=["GET"])
def get_history():
    """
    Retrieves all saved password history entries, plus statistics.

    Returns JSON:
        {
            "entries": [ {...}, ... ],
            "statistics": {
                total_passwords, average_score,
                strong_percentage, weak_percentage, reuse_attempts
            }
        }
    """
    try:
        entries = kiroku.get_all_entries()
        statistics = kiroku.get_statistics()

        return jsonify({
            "entries": entries,
            "statistics": statistics
        })

    except Exception as exc:
        traceback.print_exc()
        return error_response(f"Could not retrieve history: {str(exc)}", 500)


# ------------------------------------------------------------------
# DELETE /history/<id>
# ------------------------------------------------------------------
@app.route("/history/<int:entry_id>", methods=["DELETE"])
def delete_history_entry(entry_id):
    """
    Deletes a single password history entry by its database ID.
    """
    try:
        deleted = kiroku.delete_entry(entry_id)

        if not deleted:
            return error_response(f"No history entry found with id {entry_id}.", 404)

        return jsonify({"message": f"Entry {entry_id} deleted successfully."})

    except Exception as exc:
        traceback.print_exc()
        return error_response(f"Delete failed: {str(exc)}", 500)


# ------------------------------------------------------------------
# DELETE /history (clear all)
# ------------------------------------------------------------------
@app.route("/history", methods=["DELETE"])
def clear_history():
    """
    Deletes ALL password history entries. Use with caution.
    """
    try:
        kiroku.clear_all_entries()
        return jsonify({"message": "All history entries cleared."})

    except Exception as exc:
        traceback.print_exc()
        return error_response(f"Clear failed: {str(exc)}", 500)


# ------------------------------------------------------------------
# GET /report
# ------------------------------------------------------------------
@app.route("/report", methods=["GET"])
def get_report():
    """
    Generates and returns a downloadable report of the password history.

    Query params:
        format=json (default) or format=pdf

    Returns:
        A JSON payload, or a downloadable PDF file.
    """
    try:
        report_format = request.args.get("format", "json").lower()
        entries = kiroku.get_all_entries()
        statistics = kiroku.get_statistics()

        if report_format == "pdf":
            file_path = hokoku.generate_pdf_report(entries, statistics)
            return send_file(file_path, as_attachment=True)

        elif report_format == "json":
            file_path = hokoku.generate_json_report(entries, statistics)
            return send_file(file_path, as_attachment=True)

        else:
            return error_response("Invalid format. Use 'json' or 'pdf'.")

    except Exception as exc:
        traceback.print_exc()
        return error_response(f"Report generation failed: {str(exc)}", 500)


# ------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------
if __name__ == "__main__":
    # debug=True is fine for local development use.
    # Should be disabled in any real production deployment.
    app.run(debug=True, host="0.0.0.0", port=5000)
