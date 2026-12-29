from __future__ import annotations

import csv
import io
import os
from datetime import datetime, timedelta

from flask import Flask, Response, jsonify, redirect, render_template, request, url_for
from sqlalchemy import func

from .alerts import create_alert
from .config import MODEL_PATH
from .db import Alert, BlockedIP, SessionLocal, init_db
from .feedback import give_feedback, self_heal_tick
from .ndr import predict_flow
from .security import csv_safe, init_security, validate_flow

app = Flask(__name__)
init_security(app)

# Make the project "just run": create tables if needed.
init_db()


@app.template_filter("fmt_ts")
def fmt_ts(value):
    if not value:
        return "-"
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


@app.route("/")
def dashboard():
    session = SessionLocal()

    # "Recent" should feel recent.
    alerts = session.query(Alert).order_by(Alert.id.desc()).limit(100).all()
    blocked = session.query(BlockedIP).order_by(BlockedIP.last_blocked.desc()).all()

    total_alerts = session.query(func.count(Alert.id)).scalar() or 0
    attack_count = (
        session.query(func.count(Alert.id)).filter(Alert.is_attack.is_(True)).scalar() or 0
    )
    benign_count = max(total_alerts - attack_count, 0)

    since = datetime.utcnow() - timedelta(hours=1)
    recent_total_1h = (
        session.query(func.count(Alert.id)).filter(Alert.timestamp >= since).scalar() or 0
    )
    recent_fp_1h = (
        session.query(func.count(Alert.id))
        .filter(Alert.timestamp >= since, Alert.feedback_label == "FP")
        .scalar()
        or 0
    )
    fp_rate_1h = (recent_fp_1h / recent_total_1h) if recent_total_1h else 0.0

    session.close()

    model_present = os.path.exists(MODEL_PATH)
    model_mtime = (
        datetime.utcfromtimestamp(os.path.getmtime(MODEL_PATH)).strftime("%Y-%m-%d %H:%M:%S UTC")
        if model_present
        else None
    )

    stats = {
        "total_alerts": total_alerts,
        "attack_count": attack_count,
        "benign_count": benign_count,
        "recent_total_1h": recent_total_1h,
        "fp_rate_1h": fp_rate_1h,
        "blocked_count": len(blocked),
    }

    return render_template(
        "dashboard.html",
        alerts=alerts,
        blocked=blocked,
        stats=stats,
        model_present=model_present,
        model_mtime=model_mtime,
    )


@app.route("/test_ingest", methods=["POST"])
def test_ingest():
    fake_flow = {
        "src_ip": "10.0.0.5",
        "dst_ip": "192.168.1.10",
        "src_port": 12345,
        "dst_port": 80,
        "protocol": "TCP",
    }
    # Minimal mapping into CICIDS feature space so the model uses at least one real feature.
    fake_flow.setdefault("Destination Port", fake_flow["dst_port"])
    detection = predict_flow(fake_flow)
    create_alert(fake_flow, detection, model_version="v1")
    return redirect(url_for("dashboard"))


@app.route("/ingest_flow", methods=["POST"])
def ingest_flow():
    try:
        flow = validate_flow(request.get_json())
        # Minimal mapping into CICIDS feature space so the model uses at least one real feature.
        flow.setdefault("Destination Port", flow["dst_port"])
        detection = predict_flow(flow)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    alert = create_alert(flow, detection, model_version="v1")

    return jsonify(
        {
            "alert_id": alert.id,
            "is_attack": alert.is_attack,
            "severity": alert.severity,
            "probability": alert.probability,
            "src_ip": alert.src_ip,
            "dst_ip": alert.dst_ip,
        }
    )


@app.route("/alerts", methods=["GET"])
def list_alerts():
    session = SessionLocal()
    alerts = session.query(Alert).order_by(Alert.id.desc()).limit(100).all()
    session.close()

    result = []
    for a in alerts:
        result.append(
            {
                "id": a.id,
                "timestamp": a.timestamp.isoformat(),
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "severity": a.severity,
                "probability": a.probability,
                "feedback": a.feedback_label,
                "is_attack": a.is_attack,
            }
        )
    return jsonify(result)


@app.route("/feedback/<int:alert_id>", methods=["POST"])
def feedback(alert_id):
    body = request.get_json()
    label = body.get("label") if isinstance(body, dict) else None

    if label not in ("TP", "FP"):
        return jsonify({"error": "label must be TP or FP"}), 400

    updated = give_feedback(alert_id, label)

    if not updated:
        return jsonify({"error": "alert not found"}), 404

    return jsonify({"status": "ok"})


@app.route("/self_heal", methods=["POST"])
def self_heal():
    actions = self_heal_tick()
    return jsonify({"actions": actions})


@app.route("/reset_db", methods=["POST"])
def reset_db():
    session = SessionLocal()
    session.query(Alert).delete()
    session.query(BlockedIP).delete()
    session.commit()
    session.close()
    return redirect(url_for("dashboard"))


@app.route("/export_alerts", methods=["GET"])
def export_alerts():
    session = SessionLocal()
    alerts = session.query(Alert).order_by(Alert.id.asc()).all()
    session.close()

    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")

    writer.writerow(
        [
            "id",
            "timestamp",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            "severity",
            "probability",
            "is_attack",
            "feedback_label",
            "model_version",
        ]
    )

    for a in alerts:
        writer.writerow(
            [
                a.id,
                a.timestamp,
                csv_safe(a.src_ip),
                csv_safe(a.dst_ip),
                csv_safe(a.src_port),
                csv_safe(a.dst_port),
                csv_safe(a.protocol),
                a.severity,
                a.probability,
                a.is_attack,
                a.feedback_label,
                a.model_version,
            ]
        )

    csv_data = output.getvalue()

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=alerts_export.csv"},
    )


@app.route("/blocked_ips", methods=["GET"])
def blocked_ips():
    session = SessionLocal()
    rows = session.query(BlockedIP).order_by(BlockedIP.last_blocked.desc()).all()
    session.close()

    data = []
    for b in rows:
        data.append(
            {
                "ip": b.ip,
                "reason": b.reason,
                "block_count": b.block_count,
                "first_blocked": b.first_blocked.isoformat(),
                "last_blocked": b.last_blocked.isoformat(),
            }
        )
    return jsonify(data)


if __name__ == "__main__":
    # The debugger lets anyone who can reach the port run code, so it is opt-in.
    app.run(debug=os.environ.get("SOC_DEBUG") == "1")
