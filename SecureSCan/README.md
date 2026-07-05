# SecureScan – A Simple Web Vulnerability Scanner

**BCA Final Year Project**  
GRD Institute of Management & Technology, Dehradun  
Sri Dev Suman Uttarakhand University, New Tehri  
Session: 2025–26

---

## About

SecureScan is a web-based vulnerability scanner built with Python and Flask.  
It checks websites for common security misconfigurations and weaknesses.

---

## What It Scans

| Check | Severity |
|---|---|
| HTTP instead of HTTPS | High |
| Missing security headers (CSP, HSTS, X-Frame-Options, etc.) | Medium |
| Server / technology info exposed | Low |
| Insecure cookies (missing Secure / HttpOnly flags) | Medium |
| Exposed admin panels (/admin, /wp-admin, etc.) | High |
| Directory listing enabled | Medium |
| Possible SQL injection error messages | Critical |
| Possible XSS reflection | High |

---

## Tech Stack

- **Backend** – Python, Flask
- **HTTP Requests** – `requests` library
- **Frontend** – HTML, Bootstrap 5, vanilla JS
- **No database** – results generated and displayed in real time

---

## Setup & Run

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the app
python app.py

# 3. Open in browser
http://127.0.0.1:5000
```

---

## Project Structure

```
securescan/
├── app.py              # Flask routes
├── scanner.py          # All vulnerability checks
├── requirements.txt
├── templates/
│   └── index.html      # Frontend UI
└── static/
    ├── css/style.css
    └── js/main.js
```

---

## Disclaimer

This tool is built for **educational and demonstration purposes only**.  
Do not use it to scan websites you do not own or have permission to test.
