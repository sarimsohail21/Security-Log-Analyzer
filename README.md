# Security Log Analyzer and Automated Alert System

## Project Overview

A Python-based educational security log analyzer that processes synthetic system logs, identifies suspicious activities using transparent detection rules, and generates security alerts with supporting evidence.

## Team

- Abdul Aziz Butt
- Sarim Sohail

## Current Progress — 60% Checkpoint

Implemented so far:

- CSV and JSON log input
- Validation of required CSV columns and JSON structure
- Normalization into one common event format
- Four detection rules:
  - R1: Repeated failed logins
  - R2: Successful login after repeated failures
  - R3: Privilege change
  - R4: Repeated access denied
- Alerts with ID, severity, affected username/IP, reason and evidence
- Alert storage in JSON
- Terminal summary of records read, valid records, bad records and alerts
- Unit tests for the parser, normalizer, storage and rules
- One integration test using the sample dataset
- Expected alerts for the sample dataset

The current sample contains 12 valid events and produces 4 alerts.

## Technologies

- Python 3
- CSV and JSON
- Python `unittest`
- VS Code and GitHub

Only Python's built-in libraries are used at this checkpoint, so no extra packages need to be installed.

## Project Structure

- `data` — sample logs and expected alerts
- `src` — parser, normalizer, rules, alerts and storage modules
- `Tests` — unit and integration tests
- `Outputs` — generated alert files
- `Docs` — project documentation
- `main.py` — connects the complete analysis flow

## How to Run

From the project folder:

```powershell
python main.py
```

This analyzes `data/sample_logs.csv` and saves alerts to `Outputs/alerts.json`.

A different CSV or JSON file can be analyzed with:

```powershell
python main.py --input data/sample_logs.csv --output Outputs/alerts.json
```

## How to Run Tests

```powershell
python -m unittest discover -s Tests -v
```

## Remaining Work

- Text-log input
- CSV and SQLite alert storage
- Unusual activity volume rule
- Larger labelled dataset with more malformed records
- Precision, recall, F1 score and false-positive-rate evaluation
- Performance and repeatability testing
- Final report and presentation

## Ethical Considerations

Only synthetic, public, or explicitly authorized log data will be used. This project is for detection and reporting; it does not automatically block users or devices.

AI assistance was used during development as permitted by the instructor. The team is responsible for reviewing, testing and explaining the submitted work.
