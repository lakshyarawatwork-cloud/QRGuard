# QRGuard

QRGuard is a security scanner developed to inspect QR-code payloads before a user opens them. The project focuses on detecting suspicious or malicious URLs hidden inside QR codes and presenting an explainable risk verdict instead of immediately redirecting the user.

**Core principle:** Scan First - Analyze First - Open Later

## Project Team

| Member | SAP ID | Primary Role |
|---|---:|---|
| Lakshya Rawat | 590022423 | Backend and Threat Model |
| Krishna Kaushik | 590024393 | Frontend and Security Pipeline |
| Aayushi Singh | 590029060 | UI/UX and Risk Visualization |

**Faculty:** Dr Navin  
**Course:** Information Technology & Cyber Security (ITCS), UPES

## What QRGuard Does

1. Accepts a QR image or scanner input.
2. Decodes the embedded payload.
3. Identifies URL-related threat indicators.
4. Applies a weighted heuristic risk score.
5. Classifies the result as Safe, Suspicious, or Malicious.
6. Shows the detected factors so the user can make an informed decision.

The security checks include URL structure, raw IP hosts, suspicious ports, insecure HTTP, suspicious keywords, shortened URLs, Punycode/homoglyph patterns, and other lexical indicators implemented in the project.

## Repository Structure

- `index.html` - QRGuard web interface
- `server.py` - Python/FastAPI backend
- `server.js` - Node/Express server implementation
- `generate_qrs.py` - utility for generating test QR codes
- `jsqr.min.js` - QR decoding library used by the web interface
- `package.json` / `package-lock.json` - Node dependencies
- `scans.db` - local scan-history database included with the project

## Run with Python / FastAPI

Install the Python dependencies required by `server.py`, then start the application with Uvicorn/FastAPI according to your local environment. Open the local address shown in the terminal in a browser.

## Run with Node.js

```bash
npm install
node server.js
```

Then open the local address printed by the server.

## Risk Classification

QRGuard combines detected threat indicators into an explainable risk score. The project uses three output levels:

- Safe: low-risk indicators
- Suspicious: requires user caution
- Malicious: strong phishing or unsafe-URL indicators

The scoring approach is heuristic and weighted; the interface also reports the factors that contributed to the verdict.

## Academic Dataset Reference

The project study and heuristic design reference the **Benign and Malicious QR Codes** dataset by Samah Sadiq on Kaggle, containing 200,000 QR samples with a balanced benign/malicious split.

## GitHub Repository

https://github.com/lakshyarawatwork-cloud/QRGuard

## Disclaimer

QRGuard is an academic cybersecurity project. A Safe result should not be treated as an absolute guarantee that a destination is trustworthy. Users should still avoid entering sensitive information on unfamiliar websites.
