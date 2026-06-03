from .db import SessionLocal, Alert


def map_severity(probability: float, is_attack: bool) -> str:
    if not is_attack:
        if probability >= 0.60:
            return "LOW"
        return "INFO"

    if probability >= 0.95:
        return "CRITICAL"
    elif probability >= 0.80:
        return "HIGH"
    elif probability >= 0.50:
        return "MEDIUM"
    else:
        return "LOW"


def create_alert(flow: dict, detection_result: dict, model_version: str = "v1"):
    session = SessionLocal()

    probability = float(detection_result.get("probability", 0.0) or 0.0)
    is_attack = bool(detection_result.get("is_attack", False))
    severity = map_severity(probability, is_attack)

    alert = Alert(
        src_ip=flow.get("src_ip"),
        dst_ip=flow.get("dst_ip"),
        src_port=flow.get("src_port"),
        dst_port=flow.get("dst_port"),
        protocol=flow.get("protocol", "TCP"),
        severity=severity,
        probability=probability,
        is_attack=is_attack,
        model_version=model_version,
    )

    session.add(alert)
    session.commit()
    session.refresh(alert)
    session.close()

    return alert
