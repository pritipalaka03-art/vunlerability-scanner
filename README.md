# vunlerability-scanner
"Mini Vulnerability Scanner script built for Thiranex Internship".
# Mini Vulnerability Scanner

A Python-based network and web application security scanner built as part of the **Thiranex Internship**.

## Features
- **Port Scanner:** Checks common open ports (21, 22, 80, 443, etc.) using socket connections.
- **Header Vulnerability Check:** Identifies missing HTTP security headers like `X-Frame-Options` and `Content-Security-Policy`.
- **Banner Grabbing:** Extracts server version information from HTTP response headers.
- **Report Generation:** Saves findings into a timestamped `.txt` report file automatically.

## How to Run

1. Clone or download this repository.
2. Install dependencies:
   ```bash
   pip install requests
