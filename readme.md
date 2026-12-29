# 🛡️ AI-Powered Self-Healing SOC

## Overview

AI-Powered Self-Healing SOC is a Security Operations Center (SOC) platform that combines machine learning-driven threat detection with automated incident response. The system analyzes network activity, generates security alerts, and performs self-healing actions to help reduce response time and improve operational efficiency.

Designed for cybersecurity monitoring and incident management, the platform provides a centralized dashboard for threat visibility, alert tracking, and automated remediation workflows.

---

## Key Features

* Machine Learning-Based Threat Detection
* Network Detection and Response (NDR)
* Real-Time Alert Monitoring
* Automated Incident Response
* Self-Healing Remediation Engine
* Alert Export and Reporting
* REST API Integration
* Interactive SOC Dashboard
* Threat Containment and IP Blocking

---

## Technology Stack

* Python
* Flask
* Scikit-learn
* SQLite
* HTML, CSS, JavaScript
* CICIDS2017 Dataset

---

## Dataset

This project was developed and evaluated using the **CICIDS2017 dataset**, a widely recognized benchmark dataset for intrusion detection and network security research. The dataset contains both benign and malicious network traffic patterns and was used to train the Network Detection & Response (NDR) model implemented in this platform.

To keep the repository lightweight and maintain manageable file sizes, the dataset is not included in this repository.

For dataset information and download instructions, please refer to:

```text
data/README.md
```

---


## Project Structure

```text
SELF_HEALING_SOC/
│
├── data/
├── models/
├── soc/
│   ├── static/
│   ├── templates/
│   ├── alerts.py
│   ├── api.py
│   ├── config.py
│   ├── db.py
│   ├── feedback.py
│   └── ndr.py
│
├── self_heal_job.py
├── train_ndr.py
├── requirements.txt
└── README.md
```

---

## Installation

### Clone the Repository

```bash
git clone https://github.com/your-username/AI-Powered-Self-Healing-SOC.git
cd AI-Powered-Self-Healing-SOC
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Train the Detection Model

```bash
python train_ndr.py
```

---

## Running the Platform

### Start the SOC Backend

```bash
python -m soc.api
```

### Open the Dashboard

```text
http://127.0.0.1:5000/
```

> Database tables are automatically created during startup.

---

## Testing

### Generate a Sample Alert

Click **Generate Test Alert** on the dashboard, or run:

```bash
curl -X POST http://127.0.0.1:5000/test_ingest
```

### View Alerts

```text
http://127.0.0.1:5000/alerts
```

### Export Alerts

```text
http://127.0.0.1:5000/export_alerts
```

### Execute Self-Healing Workflow

```bash
curl -X POST http://127.0.0.1:5000/self_heal
```

### Submit a Custom Network Flow

```bash
curl -X POST http://127.0.0.1:5000/ingest_flow \
  -H "Content-Type: application/json" \
  -d '{"src_ip": "10.0.0.5", "dst_ip": "192.168.1.10", "src_port": 12345, "dst_port": 80, "protocol": "TCP"}'
```

### Run the Tests

```bash
python -m unittest discover -s tests -t .
```

---

## Security Notes

* The server listens on `127.0.0.1` and answers only to `127.0.0.1` and `localhost`. It has no login, so do not expose it to a network.
* Requests that change data are refused when they come from another website.
* The Flask debugger is off. Set `SOC_DEBUG=1` to turn it on while developing.
* `models/ndr_model.pkl` is a pickle file, which can run code when loaded. Only use a model you trained or trust.

---

## Future Enhancements

* Threat Intelligence Feed Integration
* SIEM Integration
* Advanced Behavioral Analytics
* Automated Firewall Rule Management
* Real-Time Threat Visualization
* Multi-Tenant SOC Support

---

## Project Objective

This project demonstrates the integration of machine learning, network threat detection, security monitoring, and automated incident response within a modern Security Operations Center environment.
