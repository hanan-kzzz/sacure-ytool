# CCTV Security Auditor

A defensive Python command-line security auditing application for **Linux and Windows** designed to evaluate the HTTP, HTTPS, and RTSP authentication posture, session security, rate-limiting resilience, and input-validation hygiene of **authorized local laboratory CCTV devices** (Hikvision, Zibronics, ONVIF-compatible cameras, and local simulated servers).

---

## Defensive Security Philosophy & Scope

**CCTV Security Auditor** is strictly built for defensive configuration assessment on hardware you own or are explicitly authorized to test in an isolated laboratory network.

- **Default Target**: `127.0.0.1` (`localhost`)
- **Explicit Authorization**: Interactive confirmation or `--confirm-authorized` is required before any live check.
- **Local Allowlist Enforcement**: Public IP addresses, CIDR ranges, wildcards, link-local addresses, and network-wide camera discovery are blocked. Only `localhost` and explicitly allowlisted RFC 1918 private lab hosts are permitted.
- **No Brute-Forcing or Credential Discovery**: Rate-limit verification uses **one designated test account** and a small capped number of synthetic invalid probes (`<= 10`), stopping immediately on lockout or `429` throttling. No password lists, default credential lists, or authentication bypass techniques exist.
- **Harmless Input Validation Checks**: SQL injection prevention checks use non-exploitative syntactic boundary characters to detect unparameterized query error leakage or unhandled `HTTP 500` responses without destructive operations or database assumptions.
- **Automatic Redaction**: Passwords, `Authorization` headers, Digest nonces/opaque tokens, RTSP session IDs, and `Set-Cookie` values are automatically stripped (`[REDACTED]`) from terminal output, SQLite storage, TXT reports, and JSON reports.

---

## Project Architecture

```text
cctv-security-auditor/
├── main.py                  # Interactive CLI entry point & instant URL credential finder
├── login.html               # Laboratory CCTV login interface
├── server.py                # Local web server for lab testing
├── config.py                # Device profiles, safety limits, allowlist & IP validation
├── requirements.txt         # Minimal dependencies (requests, rich)
├── install.sh               # Automated Linux installation & verification script
├── install-termux.sh        # Automated Termux (Android) installation script
├── install.ps1              # Automated Windows PowerShell installation script
├── install.bat              # Windows Command Prompt wrapper for install.ps1
├── README.md
├── wordlists/
│   └── credentials.txt      # Bulk username:password credential wordlist
├── modules/
│   ├── http_audit.py        # HTTP/HTTPS port, TLS/cipher/cert, endpoint & auth checks
│   ├── rtsp_audit.py        # RTSP OPTIONS, DESCRIBE, SETUP, session & timeout checks
│   ├── authentication.py    # Basic/Digest config inspection, form checks, safe clients
│   ├── rate_limit.py        # Single-user capped brute-force & lockout resistance checks
│   ├── sql_safety.py        # Harmless SQL error leakage & input-validation assessment
│   ├── security_headers.py  # HSTS, CSP, XFO, XCTO, Cache-Control & cookie flags
│   └── reporting.py         # Scoring, risk grading, redaction, TXT & JSON reports
├── database/
│   └── database.py          # Parameterized SQLite persistence for audit history
└── examples/
    ├── simulated_cctv_server.py
    └── sample_config.json
```

---

## Linux Installation

Run the provided installation script on Linux (requires Python 3.9+ and `python3-venv`):

```bash
cd cctv-security-auditor
chmod +x install.sh
./install.sh
```

`install.sh` automatically:
1. Checks Python 3 availability and `venv` support.
2. Creates a `.venv` virtual environment.
3. Installs `requests` and `rich` from `requirements.txt`.
4. Creates `reports/` and `database/` directories.
5. Initializes the SQLite database (`database/auditor.db`).
6. Runs CLI dry-run verification and the full `unittest` suite.

Activate the environment and start the application:

```bash
source .venv/bin/activate
python3 main.py
```

---

## Termux (Android) Installation

To run on Android via **Termux**:

1. Open Termux and install Python + Git:
```bash
pkg update && pkg install python git -y
```

2. Clone or navigate to the repository:
```bash
cd cctv-security-auditor
```

3. Run the Termux installer:
```bash
chmod +x install-termux.sh
./install-termux.sh
```

4. Run the auditor:
```bash
# Instant URL credential finder:
python main.py https://instaprivacy-lab.netlify.app/

# Or open interactive menu:
python main.py
```

---

## Windows Installation

Run the PowerShell setup script (or double-click `install.bat`) inside `cctv-security-auditor\` (requires Python 3.9+ on `PATH`):

```powershell
cd cctv-security-auditor
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Or from Command Prompt (`cmd.exe`):

```bat
cd cctv-security-auditor
install.bat
```

Activate the virtual environment and launch:

```powershell
.\.venv\Scripts\Activate.ps1
python main.py
```

Or run directly without activating:

```powershell
.\.venv\Scripts\python.exe main.py
```

To test against the local simulated server on Windows (two PowerShell terminals):

```powershell
# Terminal 1
python examples\simulated_cctv_server.py --mode vulnerable --http-port 8080 --rtsp-port 8554

# Terminal 2
python main.py --target 127.0.0.1 --profile simulated --audit complete --confirm-authorized
```

---

## Supported Device Profiles

| Profile Key | Target Environment | Default Ports (HTTP / HTTPS / RTSP) |
| :--- | :--- | :--- |
| `simulated` | Local Simulated HTTP & RTSP Lab Server | `8080 / 8443 / 8554` |
| `hikvision` | Hikvision IP Camera (Web UI & ISAPI) | `80 / 443 / 554` |
| `zibronics` | Zibronics IP Camera | `80 / 443 / 554` |
| `onvif` | Generic ONVIF-Compatible Camera | `80 / 443 / 554` |

---

## Usage Guide

### 1. Interactive Terminal Menu

Launch the interactive Rich interface:

```bash
python3 main.py
```

Menu options:
0. **Change Target Domain / IP**
C. **Set / Change Test Account Credentials** (interactive prompt for username & password)
1. **Find Username & Password** (Instant URL Scanner)
2. **HTTP Security Audit**
3. **RTSP Security Audit**
4. **Complete CCTV Security Audit**
5. **Authentication Security Assessment**
6. **Rate-Limiting Assessment**
7. **SQL Injection Prevention Assessment**
8. **View Previous Audit Reports**
9. **Export Security Report**
10. **Application Configuration**
11. **Exit**

You can also pass test credentials on the command line or from a secure file:
```bash
# Option A: Read password(s) from a text file (recommended — avoids showing in shell history)
python main.py --target 192.168.1.100 --test-username "Ghssalanallur" --password-file "passwords.txt"

# Option B: Pass directly in the command line (memory-only, never saved to disk)
python main.py --target 192.168.1.100 --test-username "Ghssalanallur" --test-password "your_password"

# Option C: In the interactive menu (option C), enter @passwords.txt when prompted for password
```

### 2. Testing Against the Local Simulated CCTV Server

Start the built-in localhost simulator in one terminal (choose `--mode vulnerable` or `--mode hardened`):

```bash
python3 examples/simulated_cctv_server.py --mode vulnerable --http-port 8080 --rtsp-port 8554
```

Run a complete audit against the simulator in another terminal:

```bash
python3 main.py --target 127.0.0.1 --profile simulated --audit complete --confirm-authorized
```

### 3. Dry-Run Simulation Mode (No Network Traffic)

Preview checks safely without sending packets:

```bash
python3 main.py --audit complete --dry-run
```

### 4. Auditing an Authorized Private Lab Camera (RFC 1918)

To audit an isolated camera at `192.168.1.50` that you own:

```bash
python3 main.py \
  --allow-target 192.168.1.50 \
  --target 192.168.1.50 \
  --profile hikvision \
  --audit complete \
  --confirm-authorized
```

### 5. Viewing & Listing Stored Audit History

```bash
python3 main.py --list-reports
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## Security Reports

Reports saved in `reports/` include both `.txt` and `.json` formats containing:
- Run UUID, UTC timestamps, target IP/host, device profile, and detected manufacturer (when identifiable)
- Overall security score (`0-100`), letter grade (`A-F`), and risk level (`Critical` to `Minimal`)
- Domain summaries (`HTTP Security`, `RTSP Security`, `Authentication & Rate-Limit`, `SQL Injection Prevention`)
- Detailed findings with severity, redacted evidence, remediation steps, and references
