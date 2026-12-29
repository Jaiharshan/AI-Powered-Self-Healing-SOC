# 🛡️ AI-Powered Self-Healing SOC

**Spots suspicious network traffic with machine learning, learns from an analyst's feedback, and flags repeat attackers for blocking.**

![Dashboard with scored alerts and analyst feedback](docs/images/dashboard.png)

*The dashboard with made-up sample alerts.*

## What it does

A Security Operations Center (SOC) watches a network for attacks. Most of that work is repetitive: read an alert, decide whether it is real, block the attacker. This project is a small working prototype of that loop.

| Step | What happens |
|---|---|
| **Detect** | A random forest model scores each network flow from 0 to 1. A score of 0.5 or more is an attack |
| **Alert** | The flow, its score and a severity are saved and shown on the dashboard |
| **Review** | An analyst marks the alert **TP** (real attack) or **FP** (false alarm) |
| **Heal** | An address with 3 confirmed attacks in 24 hours is added to the block list. If more than 30% of the last hour's alerts are false alarms, it suggests tuning |

```mermaid
flowchart LR
    A[Network flow] --> B[Random forest model]
    B --> C[(Alerts database)]
    C --> D[Dashboard]
    D -->|TP or FP| E[Analyst feedback]
    E --> F{Self-heal}
    F -->|3 confirmed attacks in 24 h| G[Block list]
    F -->|Over 30% false alarms| H[Suggest tuning]
```

> The block list is a record in the database. The project does not change a real firewall.

## The model

A random forest of 200 trees, trained on up to 200,000 flows from the [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) intrusion detection dataset. It reads 78 features of each flow, such as packet sizes, timing and TCP window size.

![Top 10 features by importance](docs/images/feature-importance.png)

Packet sizes sent by the client matter most. No single feature dominates, so the model weighs many weak hints together.

**Send as many features as you can.** Any feature missing from a flow counts as 0. With only addresses and ports, as in the example below, the score means very little.

`python train_ndr.py` prints precision and recall for your own training run. The dataset is not included; see [data/README.md](data/README.md).

## Get started

```bash
git clone https://github.com/Jaiharshan/AI-Powered-Self-Healing-SOC.git
cd AI-Powered-Self-Healing-SOC
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m soc.api
```

Open <http://127.0.0.1:5000/> and click **Generate Test Alert**. A trained model is included, so you do not need the dataset to try it.

## API

| Request | What it does |
|---|---|
| `POST /ingest_flow` | Score a flow and save the alert |
| `GET /alerts` | List alerts as JSON |
| `POST /feedback/<id>` | Send `{"label": "TP"}` or `{"label": "FP"}` |
| `POST /self_heal` | Run the self-healing step |
| `GET /blocked_ips` | List blocked addresses |
| `GET /export_alerts` | Download alerts as CSV |
| `POST /test_ingest` | Create a sample alert |
| `POST /reset_db` | Delete all alerts |

```bash
curl -X POST http://127.0.0.1:5000/ingest_flow \
  -H "Content-Type: application/json" \
  -d '{"src_ip": "10.0.0.5", "dst_ip": "192.168.1.10", "src_port": 12345, "dst_port": 80, "protocol": "TCP", "Flow Duration": 1200, "Fwd Packet Length Max": 512}'
```

## Project layout

```text
soc/api.py         web routes and dashboard
soc/ndr.py         model training and scoring
soc/feedback.py    analyst feedback and self-healing rules
soc/security.py    input checks and browser protections
soc/db.py          database tables
models/            trained model
train_ndr.py       retrain the model
self_heal_job.py   run self-healing on a schedule
tests/             python -m unittest discover -s tests -t .
```

Built with Python, Flask, scikit-learn, SQLAlchemy and SQLite.

## Security notes

* There is no login. The server answers only on `127.0.0.1` and `localhost`, so do not expose it to a network.
* Requests that change data are refused when they come from another website.
* The Flask debugger is off. Set `SOC_DEBUG=1` to turn it on while developing.
* `models/ndr_model.pkl` is a pickle file, which can run code when loaded. Only use a model you trained or trust.

## Ideas for later

Threat intelligence feeds, SIEM integration, and applying blocks to a real firewall.
