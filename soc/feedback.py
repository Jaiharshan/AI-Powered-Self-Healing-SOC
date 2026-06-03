from datetime import datetime, timedelta
from sqlalchemy import func

from .db import SessionLocal, Alert, BlockedIP

FP_RATE_THRESHOLD = 0.30
BLOCK_IP_THRESHOLD = 3


def give_feedback(alert_id: int, label: str):
    label = label.upper()
    if label not in ("TP", "FP"):
        raise ValueError("label must be 'TP' or 'FP'")

    session = SessionLocal()
    alert = session.query(Alert).filter(Alert.id == alert_id).first()

    if not alert:
        session.close()
        return None

    alert.feedback_label = label
    session.commit()
    session.close()
    return alert


def calculate_fp_rate(window_minutes: int = 60) -> float:
    session = SessionLocal()
    since = datetime.utcnow() - timedelta(minutes=window_minutes)

    total = (
        session.query(func.count(Alert.id))
        .filter(Alert.timestamp >= since)
        .scalar() or 0
    )

    fp = (
        session.query(func.count(Alert.id))
        .filter(Alert.timestamp >= since, Alert.feedback_label == "FP")
        .scalar() or 0
    )

    session.close()

    if total == 0:
        return 0.0

    return fp / total


def auto_adjust_on_fp():
    actions = []
    fp_rate = calculate_fp_rate()

    if fp_rate > FP_RATE_THRESHOLD:
        actions.append(f"High FP rate detected ({fp_rate:.2f}). Consider tuning thresholds/rules.")
    else:
        actions.append(f"FP rate normal ({fp_rate:.2f}). No change.")

    return actions


def auto_block_repeat_offenders():
    actions = []
    session = SessionLocal()
    since = datetime.utcnow() - timedelta(hours=24)

    rows = (
        session.query(Alert.src_ip, func.count(Alert.id).label("tp_count"))
        .filter(Alert.timestamp >= since, Alert.feedback_label == "TP")
        .group_by(Alert.src_ip)
        .all()
    )

    for src_ip, tp_count in rows:
        if tp_count >= BLOCK_IP_THRESHOLD and src_ip:
            blocked = session.query(BlockedIP).filter(BlockedIP.ip == src_ip).first()

            if blocked:
                blocked.block_count += 1
                blocked.last_blocked = datetime.utcnow()
                blocked.reason = f"Repeated TPs ({tp_count}) in last 24h."
            else:
                blocked = BlockedIP(
                    ip=src_ip,
                    reason=f"Auto-blocked: {tp_count} TPs in last 24h.",
                )
                session.add(blocked)

            actions.append(f"IP {src_ip} auto-blocked (TPs={tp_count}).")

    session.commit()
    session.close()
    return actions


def self_heal_tick():
    actions = []
    actions.extend(auto_adjust_on_fp())
    actions.extend(auto_block_repeat_offenders())

    print("[SELF-HEAL]")
    for a in actions:
        print("  -", a)

    return actions
