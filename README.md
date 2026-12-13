# 🛡️ PhishGuard
### URL Security Analysis Platform

PhishGuard is a Python-based educational cybersecurity project that analyzes website URLs and identifies potentially suspicious characteristics using heuristic-based detection.

## 🚀 Features

- URL validation
- Domain extraction
- Suspicious keyword detection
- IP address detection
- URL shortener detection
- Suspicious URL pattern analysis
- Risk scoring (0–100)
- Risk classification (LOW, MEDIUM, HIGH)
- Visual risk gauge
- Persistent scan history
- Detailed scan reports
- Automated unit testing

## 🧰 Technologies Used

- Python
- Streamlit
- Regular Expressions
- IP Address Validation
- JSON
- HTML & CSS
- Python Unittest

## 📁 Project Structure

```text
PhishGuard/
│
├── app.py
├── analyzer.py
├── test_analyzer.py
├── history.json
├── README.md
└── .venv/
```

## ⚙️ Installation

1. Clone or download this repository.
2. Open the project folder.
3. Install Streamlit:

```bash
pip install streamlit
```

4. Run the application:

```bash
python -m streamlit run app.py
```

5. Open the local URL displayed in the terminal.

## 🧪 Run Tests

```bash
python -m unittest test_analyzer.py
```

## 📊 Risk Classification

| Score | Risk Level |
|---|---|
| 0–29 | LOW |
| 30–59 | MEDIUM |
| 60–100 | HIGH |

## ⚠️ Limitations

- Uses heuristic-based URL analysis.
- Does not perform real-time threat intelligence checks.
- Does not guarantee that a website is safe or malicious.
- HTTPS alone does not establish website authenticity.

## 🎯 Project Purpose

PhishGuard was developed as an educational cybersecurity project to demonstrate URL analysis, suspicious pattern detection, risk scoring, and Python-based web application development.

---

**PhishGuard | Educational Cybersecurity Project**