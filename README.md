# CyberShield Mac Security Auditor

A beginner-friendly, local-only macOS security posture dashboard. It checks a small set of built-in macOS security settings and provides recommendations.

## Features

- FileVault encryption status
- macOS Application Firewall status
- Gatekeeper assessment status
- System Integrity Protection (SIP) status
- Automatic software update check schedule
- Firewall stealth mode status
- Time Machine destination configuration
- macOS version, Mac model and CPU architecture
- Local dashboard, status filters and JSON report download

## Safety and limitations

- **Read-only:** the app does not enable/disable settings, install updates, change firewall rules, or modify system configuration.
- **Local only:** Flask binds to `127.0.0.1` on port `5001`; it is not exposed to your Wi-Fi network.
- No administrator password or `sudo` is required.
- Some checks can return `Unverified` depending on macOS version, permissions, or command output. `Unverified` is not counted as a pass or warning.
- The posture percentage is a simple ratio of passed checks to passed-plus-warning checks. It is not a security rating, certification, or guarantee.
- The update check reports whether automatic update checks are scheduled; it does **not** verify every automatic download/installation option. Apple documents those options in System Settings → General → Software Update → Automatic Updates: https://support.apple.com/guide/mac-help/mchla7037245/mac
- The Time Machine check detects whether a destination appears configured; it does not prove that a recent backup completed or can be restored.
- This is an educational baseline check, not a full security audit or a substitute for Apple's security guidance.

## Requirements

- macOS
- Python 3.10 or newer recommended
- Flask (installed from `requirements.txt`)

## Install on your Mac

Open Terminal and go to the folder where you extracted this project. For example:

```bash
cd ~/Desktop/cyber/cybershield-mac-auditor
```

Activate your existing virtual environment (adjust the path if yours is different):

```bash
source ../.venv/bin/activate
```

If you do not have a virtual environment yet, create one inside this project:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the dependency:

```bash
python -m pip install -r requirements.txt
```

Start the dashboard:

```bash
python app.py
```

Open this address in your browser:

```text
http://127.0.0.1:5001
```

Keep the Terminal window open while using the dashboard. Press `Control + C` in Terminal to stop it.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Project structure

```text
cybershield-mac-auditor/
├── app.py
├── auditor.py
├── requirements.txt
├── README.md
├── reports/
│   └── .gitkeep
├── static/
│   ├── app.js
│   └── style.css
├── templates/
│   └── index.html
└── tests/
    └── test_auditor.py
```

## Reports

After an audit, the most recent report is stored locally at `reports/latest_audit.json`. Use the dashboard's download feature only after a report has been generated.
