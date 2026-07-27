import socket
import sys
from datetime import datetime
import requests

# Common ports to scan
COMMON_PORTS = {
    21: "FTP (File Transfer)",
    22: "SSH (Secure Shell)",
    23: "Telnet (Unencrypted/Insecure)",
    25: "SMTP (Mail)",
    80: "HTTP (Web Unencrypted)",
    443: "HTTPS (Web Encrypted)",
    3306: "MySQL Database",
    8080: "HTTP-Alt"
}

# Essential HTTP Security Headers to check
SECURITY_HEADERS = [
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Content-Security-Policy"
]

def scan_ports(host):
    """Scans common TCP ports on the target host."""
    print(f"\n[+] Starting Port Scan on target: {host}")
    open_ports = []
    
    try:
        target_ip = socket.gethostbyname(host)
        print(f"[+] Target IP resolved: {target_ip}")
    except socket.gaierror:
        print("[-] Error: Hostname could not be resolved.")
        return open_ports, ""

    for port, service in COMMON_PORTS.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.8)  # Timeout for quick response
        result = sock.connect_ex((target_ip, port))
        if result == 0:
            open_ports.append((port, service))
            print(f"  [!] Open Port Found: {port} ({service})")
        sock.close()
        
    return open_ports, target_ip

def check_web_vulnerabilities(target_url):
    """Checks missing HTTP security headers and identifies Server banner versions."""
    print(f"\n[+] Checking Web Vulnerabilities on: {target_url}")
    missing_headers = []
    server_banner = "Not Disclosed / Unknown"
    
    if not target_url.startswith("http://") and not target_url.startswith("https://"):
        target_url = "http://" + target_url

    try:
        response = requests.get(target_url, timeout=5)
        headers = response.headers
        
        # Check Server Banner for potential software version disclosure
        if "Server" in headers:
            server_banner = headers["Server"]
            print(f"  [i] Server Version Identified: {server_banner}")
            
        # Check for Missing Security Headers
        for header in SECURITY_HEADERS:
            if header not in headers:
                missing_headers.append(header)
                print(f"  [!] Missing Security Header: {header}")
                
    except requests.RequestException as e:
        print(f"[-] Web Request Failed: {e}")

    return missing_headers, server_banner

def generate_report(host, ip, open_ports, missing_headers, server_banner):
    """Generates a text report summarizing all scan findings."""
    filename = f"vulnerability_report_{host.replace('.', '_')}.txt"
    with open(filename, "w") as f:
        f.write("==================================================\n")
        f.write("         MINI VULNERABILITY SCAN REPORT           \n")
        f.write("==================================================\n")
        f.write(f"Target Host : {host}\n")
        f.write(f"Target IP   : {ip}\n")
        f.write(f"Scan Date   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")

        f.write("--- 1. OPEN PORTS & SERVICES ---\n")
        if open_ports:
            for port, service in open_ports:
                f.write(f"- Port {port}: {service}\n")
        else:
            f.write("No common open ports detected.\n")

        f.write("\n--- 2. WEB APPLICATION SECURITY & HEADERS ---\n")
        f.write(f"Detected Server Banner : {server_banner}\n")
        f.write("Missing Security Headers:\n")
        if missing_headers:
            for header in missing_headers:
                f.write(f"- {header} (Increases vulnerability to XSS/Clickjacking/MIME-sniffing)\n")
        else:
            f.write("All checked security headers are properly configured.\n")
            
        f.write("\n==================================================\n")
        f.write("End of Report\n")

    print(f"\n[+] Report successfully saved to file: {filename}")

def main():
    print("--------------------------------------------------")
    print("      Thiranex Mini Vulnerability Scanner         ")
    print("--------------------------------------------------")
    
    target = input("Enter Target Host/IP (e.g., scanme.nmap.org or 127.0.0.1): ").strip()
    if not target:
        target = "scanme.nmap.org"  # Authorized public test host provided by Nmap
        print(f"[*] Using default authorized target: {target}")

    open_ports, target_ip = scan_ports(target)
    missing_headers, server_banner = check_web_vulnerabilities(target)
    
    generate_report(target, target_ip, open_ports, missing_headers, server_banner)

if __name__ == "__main__":
    main()