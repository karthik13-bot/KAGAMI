<div align="center">

# 鏡 KAGAMI

### Cyber Password Security Analyzer

*Reflect &bull; Analyze &bull; Protect*

A Japanese cyberpunk password intelligence platform that scores password strength,
estimates real-world crack resistance, and prevents password reuse &mdash; backed by a
modular, cryptographically sound Python engine.

[![Python](https://img.shields.io/badge/python-3.12%2B-00e0ff?style=flat-square)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/flask-3.x-9d3fff?style=flat-square)](https://flask.palletsprojects.com/)
[![License](https://img.shields.io/badge/license-MIT-ff2678?style=flat-square)](#license)
[![Status](https://img.shields.io/badge/status-active-3dffa0?style=flat-square)]()

</div>

---

## Overview

**KAGAMI** (鏡, *"mirror"*) reflects a password back at you the way an attacker would
see it &mdash; stripped of any assumptions, scored on measurable entropy, and checked
against the patterns that actually break passwords in the real world: dictionary
words, keyboard walks, character sequences, and outright reuse.

Weak and reused passwords remain one of the most common root causes of account
compromise. Most password meters give a vague red/yellow/green bar and little else;
KAGAMI is built to go further, treating password evaluation as a small, well-defined
security engineering problem rather than a cosmetic UI widget. Every password that
passes through the system is analyzed across eleven independent checks, scored with
a transparent mathematical model, and &mdash; if saved &mdash; is only ever stored as a
keyed SHA-256 fingerprint and a bcrypt hash. The plaintext itself never reaches disk.

The project is organized as a set of small, single-responsibility engines (see
[Japanese Engine Architecture](#japanese-engine-architecture) below), coordinated by
a thin Flask application layer. Each engine can be read, tested, and reasoned about
independently, which is deliberate: this is meant to be studied as much as used.

KAGAMI is built as a complete, production-grade cybersecurity product,
demonstrating secure-by-design password handling, applied cryptography, and
clean modular architecture end to end.

---

## Features

- **Password Analysis** &mdash; eleven checks covering length, character diversity,
  repetition, sequences, keyboard patterns, dictionary matches, and whitespace.
- **Password Generator** &mdash; cryptographically secure generation via Python's
  `secrets` module, with configurable length and character sets.
- **Entropy Calculation** &mdash; mathematically derived bits of entropy based on the
  password's actual character pool and length.
- **Crack Time Estimation** &mdash; realistic offline brute-force time estimates against
  a modern GPU-class attacker.
- **Password History** &mdash; every analyzed-and-saved password is logged with its
  score, strength, entropy, and crack time &mdash; never the password itself.
- **Reuse Detection** &mdash; a keyed SHA-256 fingerprint check rejects passwords that
  have already been saved, without ever comparing slow bcrypt hashes.
- **SQLite Database** &mdash; a lightweight, file-based, zero-configuration data layer.
- **PDF Reports** &mdash; styled, multi-page export of vault statistics and history via
  ReportLab.
- **Cyber Dashboard** &mdash; a dark, glassmorphic, Japanese-cyberpunk themed single-page
  interface with an animated strength gauge.
- **Statistics** &mdash; aggregate vault-wide metrics: average score, strong/weak
  percentages, and blocked reuse attempts.

---

## Japanese Engine Architecture

KAGAMI's backend is split into focused engines, each named for its role and each
living in its own module. No engine reaches into another's responsibility directly
&mdash; analysis, cryptography, scoring, and storage are kept deliberately separate.

| Engine | Kanji | Meaning | Module | Responsibility |
|---|---|---|---|---|
| **Kagami** | 鏡 | Mirror | `modules/kagami.py` | Runs the eleven password checks and coordinates the overall analysis pipeline. |
| **Kanri** | 管理 | Management | `database/kanri.py` | Owns every SQLite read/write; the only module that touches the database file directly. |
| **Kagi** | 鍵 | Key | `modules/kagi.py` | Cryptography engine &mdash; derives the SHA-256 reuse fingerprint and the bcrypt storage hash. |
| **Tenmon** | 天文 | Celestial Mathematics | `modules/tenmon.py` | Calculates entropy and estimates offline brute-force crack time. |
| **Shinpan** | 審判 | Judgment | `modules/shinpan.py` | Converts checks and entropy into a final 0&ndash;100 score, strength label, risk level, and letter grade. |
| **Kaizen** | 改善 | Continuous Improvement | `modules/kaizen.py` | Turns failed checks into a prioritized, de-duplicated list of improvement suggestions. |
| **Kitsune** | 狐 | Fox | `modules/kitsune.py` | Generates cryptographically secure passwords, passphrases, and pronounceable "memorable" passwords. |
| **Kiroku** | 記録 | Record | `modules/kiroku.py` | Manages saved password history: save, load, delete, clear, and reuse checks, built on top of Kanri. |
| **Hokoku** | 報告 | Report | `modules/hokoku.py` | Exports the vault's history and statistics as a styled PDF or structured JSON file. |

```
   User Input
       │
       ▼
  ┌─────────┐      ┌─────────┐      ┌─────────┐
  │ 鏡 Kagami│─────▶│ 天文 Tenmon│─────▶│ 審判 Shinpan│
  │ Checks   │      │ Entropy   │      │ Score/Grade│
  └─────────┘      └─────────┘      └────┬────┘
                                          │
                        ┌─────────────────┼─────────────────┐
                        ▼                 ▼                 ▼
                  ┌──────────┐      ┌──────────┐      ┌──────────┐
                  │ 改善 Kaizen│      │ 鍵 Kagi    │      │ 記録 Kiroku│
                  │ Suggestions│     │ Hash/Fingerprint│ │ History  │
                  └──────────┘      └──────────┘      └────┬─────┘
                                                             ▼
                                                       ┌──────────┐
                                                       │ 管理 Kanri │
                                                       │ SQLite    │
                                                       └──────────┘
```

---

## Technology Stack

**Backend**
- Python 3.12+
- Flask &mdash; application and routing layer
- SQLite &mdash; embedded database (via the standard library `sqlite3`)
- ReportLab &mdash; PDF report generation
- bcrypt &mdash; salted password hashing
- cryptography &mdash; supporting cryptographic primitives

**Frontend**
- HTML5 (semantic, accessible markup)
- CSS3 (custom properties, glassmorphism, no frameworks)
- Vanilla JavaScript (ES6, no frameworks)

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/kagami.git
cd kagami

# 2. Create a virtual environment
python3 -m venv venv

# Activate it:
#   Linux / macOS
source venv/bin/activate
#   Windows
venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
python app.py
```

The dashboard will be available at **http://127.0.0.1:5000**.

For a production deployment, use a proper WSGI server instead of Flask's
development server:

```bash
# Linux / macOS
gunicorn -w 4 -b 0.0.0.0:8000 app:app

# Windows
waitress-serve --listen=0.0.0.0:8000 app:app
```

---

## Folder Structure

```
KAGAMI/
│
├── app.py                   # Flask application entry point and API routes
├── requirements.txt          # Python dependencies
├── README.md                 # Project documentation
├── database.db                # SQLite database file (created at runtime)
│
├── database/
│   └── kanri.py                # SQLite connection and query management
│
├── modules/
│   ├── kagami.py                 # Password analysis engine
│   ├── kitsune.py                 # Secure password generator
│   ├── tenmon.py                   # Entropy and crack-time engine
│   ├── kiroku.py                    # Password history manager
│   ├── kagi.py                       # Cryptography engine (SHA-256 + bcrypt)
│   ├── shinpan.py                     # Risk scoring engine
│   ├── kaizen.py                        # Recommendation engine
│   └── hokoku.py                         # PDF / JSON report export engine
│
├── templates/
│   └── index.html            # Single-page dashboard template
│
├── static/
│   ├── css/
│   │   └── style.css          # Cyberpunk glassmorphism stylesheet
│   └── js/
│       └── script.js           # Dashboard behavior and API integration
│
├── exports/                  # Generated PDF / JSON reports
└── assets/                   # Static images and design assets
```

---

## Screenshots

<!--
  Add screenshots of the live dashboard here before publishing, for example:

  ![KAGAMI Dashboard](assets/screenshot-dashboard.png)
  ![KAGAMI Password Generator](assets/screenshot-generator.png)
  ![KAGAMI History View](assets/screenshot-history.png)
-->

---

## API Endpoints

All endpoints accept and return JSON unless otherwise noted.

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/analyze` | Analyzes a password and returns its score, strength, entropy, crack time, checks, and suggestions. |
| `POST` | `/generate` | Generates a new secure password from the supplied length and character-set options. |
| `POST` | `/save-password` | Saves a password's analysis to history (fingerprint + bcrypt hash only). Rejects duplicates. |
| `GET` | `/history` | Returns all saved history entries along with aggregate vault statistics. |
| `DELETE` | `/history/<id>` | Deletes a single history entry by its database ID. |
| `DELETE` | `/history` | Clears the entire password history. |
| `GET` | `/report?format=json` | Downloads a structured JSON export of history and statistics. |
| `GET` | `/report?format=pdf` | Downloads a styled, multi-page PDF report. |

**Example: `POST /analyze`**

```json
// Request
{
  "password": "Tr0ub4dor&3XyZ"
}
```

```json
// Response
{
  "score": 83,
  "strength": "Excellent",
  "entropy": 95.4,
  "crack_time": "Millions of years",
  "hash": "b7f2c9a1...",
  "reuse_detected": false,
  "checks": {
    "min_length": { "passed": true, "message": "Password meets the minimum length of 8 characters." }
  },
  "suggestions": [
    { "priority": 6, "category": "strategy", "message": "Consider using a long passphrase of unrelated words." }
  ]
}
```

---

## Security Features

- **SHA-256 fingerprinting** &mdash; every password is reduced to a keyed HMAC-SHA256
  fingerprint used exclusively for fast, deterministic reuse lookups.
- **bcrypt hashing** &mdash; a separately salted bcrypt hash is used for secure,
  long-term storage; it is never used for reuse comparisons.
- **Password reuse detection** &mdash; new passwords are checked against every stored
  fingerprint before being accepted, with duplicates rejected outright.
- **Entropy estimation** &mdash; entropy is calculated as password length multiplied by
  the base-2 logarithm of the character pool actually present in the password.
- **Unicode support** &mdash; non-ASCII characters are detected and factored into the
  character pool, meaningfully increasing entropy for passwords that use them.
- **Dictionary detection** &mdash; passwords are checked against a curated list of
  common and previously breached passwords.
- **Keyboard pattern detection** &mdash; straight-line keyboard walks (such as
  `qwerty` or `asdfgh`), in both directions, are detected and penalized.

---

## Future Improvements

- Dark mode enhancements and additional theme variants
- Multi-user support with authenticated accounts
- Cloud synchronization for cross-device history
- A versioned, publicly documented REST API
- Docker packaging for one-command deployment
- Email alerts for detected breach exposure
- AI-assisted, context-aware password recommendations

---

## License

This project is distributed under the **MIT License**.

```
MIT License

Copyright (c) 2026 [Your Name]

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
```

See the [LICENSE](LICENSE) file for the complete text.

---

## Author

**[Your Name]**

- GitHub: [github.com/yourusername](https://github.com/yourusername)
- LinkedIn: [linkedin.com/in/yourusername](https://linkedin.com/in/yourusername)
- Website: [yourportfolio.com](https://yourportfolio.com)

---

<div align="center">

*KAGAMI &mdash; Reflect &bull; Analyze &bull; Protect.*
*&copy; 2026 KAGAMI Security Engine*

</div>
