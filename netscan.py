# --- Imports ---

import argparse
import ipaddress
import json
import socket
import subprocess
import sys


from pathlib import PurePath

from tabulate import tabulate

# --- Target parsing and validation ---

def validate_targets(subnet=None, ip_range=None, host=None):
    if subnet is not None:
        try:
            targets = ipaddress.ip_network(subnet, strict=False)
            
        except ValueError as e:
            raise ValueError(f"Invalid CIDR: {e}")
        
        if targets.version != 4:
            raise ValueError("Please enter a valid IPv4 Subnet")
        
        return targets.hosts()

    elif ip_range is not None:
        try:
            split_range = ip_range.split("-", 1)
            start_ip = ipaddress.IPv4Address(split_range[0])
            end_ip = ipaddress.IPv4Address(split_range[1])
            if start_ip > end_ip:
                raise ValueError(f"Start IP {start_ip} is greater than end IP {end_ip}")
            targets = (ipaddress.IPv4Address(i) for i in range(int(start_ip), int(end_ip) + 1))
        except ValueError as e:
            raise ValueError(f"Invalid IP range: {e}")
        
        return targets
    
    else:
        try:
            targets = [ipaddress.IPv4Address(host)]
        except ValueError as e:
            raise ValueError(f"Invalid host address: {e}")
        
        return targets

def validate_ports(ports_input):
    port_list = []
    if "-" in ports_input:
        try:
            split_ports = ports_input.split("-", 1)
            start_port = int(split_ports[0])
            if not (1 <= start_port <= 65535):
                raise ValueError(f"Port {start_port} out of range (1-65535)")
            end_port = int(split_ports[1])
            if not (1 <= end_port <= 65535):
                raise ValueError(f"Port {end_port} out of range (1-65535)")
            if start_port > end_port:
                raise ValueError(f"Start port {start_port} is greater than end port {end_port}")
            
            for port in range(start_port, end_port + 1):
                port_list.append(port)
            #port_list = (i for i in range(start_port, end_port + 1))
        except ValueError as e:
            raise ValueError(f"Invalid Port range: {e}")
        return port_list
    elif "," in ports_input:
        try:
            split_ports = ports_input.split(",")
            for port in split_ports:
                if not (1 <= int(port) <= 65535):
                    raise ValueError(f"Port {port} out of range (1-65535)")
            for port in split_ports:
                port_list.append(int(port))
        except ValueError as e:
            raise ValueError(f"Invalid Port list: {e}")
        return port_list
    else:
        raise ValueError(f"Invalid ports specification:'{ports_input}'. Expected 'start-end' or 'p1,p2,p3...'")

# --- Discovery / Scanning ---

def alive_check(targets, os_name):
    alive_ips = []

    if os_name == "linux":
        ping_args = ["-c1","-W1"]
    elif os_name == "osx":
        ping_args = ["-c1", "-t1"]
    
    for ip in targets:
        ping_command = ["ping"] + ping_args + [str(ip)]
        res = subprocess.run(ping_command, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)   
        if res.returncode == 0:
            print(f"[+] alive {ip}")
            alive_ips.append(ip)
    return alive_ips

def scan(alive_ips, port_list):
    ports_dict = {str(ip): {} for ip in alive_ips}
    for ip in alive_ips:
        print(f"[*] {ip}")
        open_ports = scan_ports(ip, port_list)
        for port in open_ports:
            ports_dict[str(ip)][port] = {}
        
        banners = grab_banner(ip, open_ports)
        for port, banner in banners.items():
            ports_dict[str(ip)][port]["banner"] = banner
    print("[*] scan complete")
    return(ports_dict)

def scan_ports(ip, port_list):
    open_ports = []
    for port in port_list:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.settimeout(0.5)
            result = s.connect_ex((str(ip),port))
            if result == 0:
                open_ports.append(port)
        except Exception as e:
            pass
        finally:
            s.close()
    return(open_ports)


def grab_banner(ip, open_ports):
    banners = {}
    for port in open_ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.settimeout(1)
            s.connect_ex((str(ip),port))
            banner = s.recv(1024).decode().strip()
            if banner:
                banners[port] = banner
            else:
                banners[port] = None
        except socket.timeout:
            banners[port] = None
        except Exception as e:
            print(e)
        finally:
            s.close()
    return(banners)

# --- Output ---

def print_summary(ports_dict):
    print("\n[*] results (summary)\n")
    
    headers = ["HOST", "OPEN PORTS"]
    rows = []

    for host, ports_map in ports_dict.items():
        ports = sorted(ports_map.keys())
        ports_str = ", ".join(map(str, ports)) if ports else "-"
        rows.append((host, ports_str))
        
    create_table(headers, rows)

def print_details(ports_dict):
    print("\n[*] results (details)\n")
    
    headers = ["HOST", "OPEN PORT", "BANNER"]
    rows = []
    for host, ports_map in ports_dict.items():
        for port, info in ports_map.items():
            banner = info.get("banner")
            if banner is None:
                banner = "-"
            rows.append((host, port, banner))
    create_table(headers,rows)


def create_table(headers, rows):
    print(tabulate(rows, headers=headers, tablefmt="fancy_grid", numalign="center"))

def export_json(results, json_path):
    file_path = PurePath(json_path, "output.json")
    try:
        with open(file_path, 'w') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
    except OSError as e:
        print(f"Could not write file to path: {file_path}. Error: {e}")
    
# --- CLI  / parser ---

def build_parser():
    parser = argparse.ArgumentParser(description=f"Enter a subnet, IP range or a single host address. A port range is optional, per default well-known ports (1-1023) will be scanned.")
    
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('-s', '--subnet', type=str, help='A valid IPv4 Subnet in CIDR notation, i.e. 10.10.1.0/24')
    group.add_argument('-r', '--range', dest='ip_range', type=str, help='A valid IPv4 Range, i.e. 10.10.0.1-10.10.0.20')
    group.add_argument('-H', '--host', type=str, help='A single host IP, i.e. 10.10.0.5')

    parser.add_argument('-p', '--ports', type=str, default="1-1023", metavar="RANGE", help='Optional: range of valid ports (from 1 to 65535, i.e. 1-80)')
    
    parser.add_argument('-S', '--summary', action='store_true', default=False, help="Print output summary. Default: detailed Output.")
    parser.add_argument('-j', '--json', nargs="?", default=None, const=".", metavar="DIR", help="Export results as JSON. Optional: Directory Path. Default: current directory")

    return parser
       
def main():
 

    parser = build_parser()
    args = parser.parse_args()

    if sys.platform == "linux":
        os_name="linux"
    elif sys.platform == "darwin":
        os_name="osx"
    elif sys.platform == "win32":
        parser.print_help()
        raise NotImplementedError("no win support atm :(. Please use Linux or macOS")
    else:
        parser.print_help()
        raise NotImplementedError("your OS is not supported :(. Please use Linux or macOS")

    print("[*] starting mapper.py\n")
 
    print("[*] discovery scan (icmp)")

    if args.subnet is not None:
        targets = validate_targets(subnet=args.subnet)            
    elif args.ip_range is not None:
        targets = validate_targets(ip_range=args.ip_range)   
    else:
        targets = validate_targets(host=args.host)

    port_list = validate_ports(args.ports)

    alive_ips = alive_check(targets, os_name)

    print("\n[*] port scan (tcp connect)")

    results = scan(alive_ips, port_list)
    
    if args.summary:
        print_summary(results)
    else:
        print_details(results)

    if args.json is not None:
        export_json(results, args.json)

if __name__ == "__main__":
    main()