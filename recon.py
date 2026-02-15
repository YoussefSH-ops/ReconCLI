import argparse
import socket
import http.client
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
MAX_WORKERS = 100

parser = argparse.ArgumentParser("Scanner V1")
parser.add_argument("--domain", required=True, help="Enter the domain you wish to scan")
group = parser.add_mutually_exclusive_group()
group.add_argument("--scan", action='store_true')
group.add_argument("--headers", action='store_true')
group.add_argument("--robots", action='store_true')
parser.add_argument("--startport")
parser.add_argument("--endport")
parser.add_argument("--timeout")
args = parser.parse_args()

domain = args.domain
try:
    start_port = int(args.startport)
except (TypeError, ValueError):
    start_port = 1
try:
    end_port = int(args.endport)
except (TypeError, ValueError):
    end_port = 1024
try:
    timeout = float(args.timeout)
except (TypeError, ValueError):
    timeout = 0.5


# == DNS RESOLUTION ==
def dns_resolution(domain):
    success = False
    ip_addresses = None
    print(f"[+] Resolving {domain}..")
    try:
        hostname, aliases, ip_addresses = socket.gethostbyname_ex(domain)
        print(f"[+] Resolved {domain}")
        print(f"[+] A Records: ")
        for ip in ip_addresses:
            print(f"-> {ip}")
            success = True
    except socket.gaierror:
        print(f"[-] Couldn't Resolve {domain}")
    return success, ip_addresses

resolved, ips = dns_resolution(domain)

# == DNS SCANNING ==
def scan(resolved):
    if resolved and args.scan:
        if end_port >= start_port and start_port > 0 and end_port > 0 and timeout >= 0.1:
            print("[+] Staring Scan..")
            print(f"Timeout {timeout}s")
            print(f"Scanning Ports {start_port}-{end_port}..")
            for i in range(0, len(ips)):
                print(f"Scanning IP {i+1}/{len(ips)}: {ips[i]}")
                with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
                    futures = []
                    for port in range(start_port, end_port + 1):
                        future = executor.submit(port_scan, ips[i], port, timeout)
                        futures.append(future)
                    for future in as_completed(futures):
                        ip, port, status = future.result()
                        if status:
                            print(f"[OPEN] {port}")
            print("[+] Done")
        else:
            print("[-] Invalid Port Range")
def port_scan(ip, port, timeout):
    status = False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    result = sock.connect_ex((ip, port))
    if result == 0:
        status = True
    else:
        status = False
    sock.close()
    return (ip, port, status)
# == HEADER SCANNING ==
def headers(resolved):
    success = False
    if resolved and args.headers and timeout >= 0.1:
        print("Fetching Headers..")
        try:
            conn = http.client.HTTPSConnection(domain, timeout=timeout)
            conn.request("GET", "/")
            response = conn.getresponse()
            headers = response.getheaders()
            for k, v in headers:
                print(k, v)
            conn.close()
            success = True
            print("[+] Used HTTPS")
        except (ConnectionRefusedError,http.client.RemoteDisconnected,ssl.SSLError,OSError):
            pass
        if not success:
            try:
                conn = http.client.HTTPConnection(domain, timeout=timeout)
                conn.request("GET", "/")
                response = conn.getresponse()
                headers = response.getheaders()
                for k, v in headers:
                    print(k, v)
                conn.close()
                success = True
                print("[+] Used HTTP")
            except (ConnectionRefusedError,http.client.RemoteDisconnected,ssl.SSLError,OSError):
                print("[-] Failed To Fetch Headers")
# == ROBOTS SCANNING ==
def robots(resolved):
    success = False
    if resolved and args.robots and timeout >= 0.1:
        print("Fetching Robots..")
        try:
            conn = http.client.HTTPSConnection(domain, timeout=timeout)
            conn.request("GET", "/robots.txt")
            response = conn.getresponse()
            status = response.status
            if status == 200:
                print("[+] Found")
                body = response.read().decode()
                for line in body.splitlines():
                    print(line)
            elif status == 404:
                print("[-] Couldn't Find Robots")
            elif status == 403:
                print("[-] Forbidden")
            conn.close()
            success = True
            print("[+] Used HTTPS")
        except (ConnectionRefusedError,http.client.RemoteDisconnected,ssl.SSLError,OSError):
            pass
        if not success:
            try:
                conn = http.client.HTTPConnection(domain, timeout=timeout)
                conn.request("GET", "/robots.txt")
                response = conn.getresponse()
                status = response.status
                if status == 200:
                    print("[+] Found")
                    body = response.read().decode()
                    for line in body.splitlines():
                        print(line)
                elif status == 404:
                    print("[-] Couldn't Find Robots")
                elif status == 403:
                    print("[-] Forbidden")
                conn.close()
                print("[+] Used HTTP")
            except (ConnectionRefusedError,http.client.RemoteDisconnected,ssl.SSLError,OSError):
                print("[-] Failed To Fetch Robots")

def main():
    if args.scan:
        scan(resolved)
    if args.headers:
        headers(resolved)
    if args.robots:
        robots(resolved)

    

if __name__ == "__main__":
    main()