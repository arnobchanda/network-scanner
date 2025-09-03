import nmap
from pick import pick
import os
import sys
import subprocess
import ipaddress
import re
import concurrent.futures

AVAHI_TIMEOUT = 10
MAX_SCAN_THREADS = 100


def get_network_interfaces():
    """
    Identifies active, non-loopback network interfaces and returns their
    name, CIDR range, and specific IP address.
    """
    networks = []
    try:
        result = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True,
            text=True,
            check=True,
        )
        for line in result.stdout.strip().split("\n"):
            parts = line.split()
            interface_name = parts[1]
            cidr_ip = parts[3]
            if interface_name == "lo":
                continue
            ip_addr = cidr_ip.split("/")[0]
            network = ipaddress.IPv4Interface(cidr_ip).network
            networks.append((interface_name, str(network), ip_addr))
    except FileNotFoundError:
        print(
            "🛑 Error: 'ip' command not found. This script is primarily designed for Linux."
        )
        sys.exit(1)
    except Exception as e:
        print(f"An error occurred while getting network interfaces: {e}")
    return networks


def choose_network(networks):
    """
    Prompts the user to choose a network and returns the network range
    and the specific IP of the chosen interface.
    """
    if not networks:
        print("🛑 Error: No active network interfaces with an IPv4 address found.")
        sys.exit(1)

    if len(networks) == 1:
        selected_range = networks[0][1]
        interface_ip = networks[0][2]
        print(
            f"✅ Automatically selected network: {selected_range} on interface {interface_ip}"
        )
        return selected_range, interface_ip
    else:
        title = "🌐 Multiple networks detected. Please choose one to scan:"
        options = [f"{name} ({cidr})" for name, cidr, _ in networks]
        _, index = pick(options, title, indicator="->")
        return networks[index][1], networks[index][2]


def ping_host(host_ip):
    """
    Scans a single IP address to see if it's online.
    Returns the IP if online, otherwise None.
    """
    try:
        nm = nmap.PortScanner()
        # -sn: Ping Scan, -T4: Aggressive timing, -n: No DNS resolution
        nm.scan(hosts=str(host_ip), arguments="-sn -T4 -n")
        # Check if the host is in the result and its status is 'up'
        if str(host_ip) in nm.all_hosts() and nm[str(host_ip)].state() == "up":
            return str(host_ip)
        return None
    except nmap.nmap.PortScannerError:
        return None


def discover_hosts(network_range):
    """
    Discovers hosts by pinging each IP, then using the 'avahi-browse'
    command-line tool to find .local hostnames.
    """
    print(f"\n🔎 Searching for active devices in {network_range}...")
    print(f"   (Phase 1/2: Pinging all hosts with up to {MAX_SCAN_THREADS} threads)")

    live_hosts_map = {}

    try:
        # Generate a list of all IP addresses in the network range
        network = ipaddress.ip_network(network_range)
        all_hosts_to_scan = [str(ip) for ip in network.hosts()]

        live_hosts = []
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=MAX_SCAN_THREADS
        ) as executor:
            future_to_host = {
                executor.submit(ping_host, ip): ip for ip in all_hosts_to_scan
            }
            for future in concurrent.futures.as_completed(future_to_host):
                result = future.result()
                if result:
                    live_hosts.append(result)

        for host_ip in live_hosts:
            live_hosts_map[host_ip] = "-"

        print(f"   ✨ Nmap found {len(live_hosts_map)} live device(s).")

    except Exception as e:
        print(f"🛑 An error occurred during the Nmap scan phase: {e}")
        sys.exit(1)

    # --- Phase 2: Avahi-browse Scan (replaces zeroconf library) ---
    print(
        f"   (Phase 2/2: Listening for .local hostnames for {AVAHI_TIMEOUT} seconds using avahi-browse)"
    )
    avahi_map = {}
    try:
        # -a: all services, -t: terminate, -p: parsable, -r: resolve
        cmd = ["timeout", str(AVAHI_TIMEOUT), "avahi-browse", "-atpr"]
        result = subprocess.run(cmd, capture_output=True, text=True)

        # Regex to find parsable lines with an IP address
        # Example line: =;eth0;IPv4;MyDevice;_http._tcp;local;MyDevice.local;19- Fixed TypeError in choose_host function192.168.1.123;80;
        line_pattern = re.compile(r"^=;.*?;IPv4;.*?;.*?;local;(.*?);(.*?);")

        for line in result.stdout.strip().split("\n"):
            match = line_pattern.match(line)
            if match:
                hostname = match.group(1).replace(".local", "")
                ip_address = match.group(2)
                avahi_map[ip_address] = hostname

        print(
            f"   ✨ avahi-browse discovered {len(avahi_map)} device(s) with .local names."
        )
        # Merge results: update hostnames in the main map
        for ip, hostname in avahi_map.items():
            if ip in live_hosts_map:
                live_hosts_map[ip] = hostname

    except FileNotFoundError:
        print(
            "   ⚠️ Command 'avahi-browse' not found. Skipping .local hostname discovery."
        )
        print("      (On Debian/Ubuntu: sudo apt install avahi-utils)")
    except Exception as e:
        print(f"   ⚠️ An error occurred during avahi-browse scan: {e}")

    return sorted(live_hosts_map.items())


def choose_host(hosts):
    """
    Displays a TUI for the user to select a host from the discovered list.
    """
    if not hosts:
        print("\n🤷 No active hosts found in the specified range.")
        return None

    title = "✅ Found devices. Select one for a detailed scan:"
    header = f"{'IP ADDRESS':<18} HOSTNAME"
    divider = "-" * (len(header) + 5)

    options = [f"{ip:<18} {hostname}" for ip, hostname in hosts]

    display_options = [header, divider] + options

    # REMOVED the unsupported 'options_map_func' argument
    _, index = pick(display_options, title, indicator="->")
    if not isinstance(index, int) or index < 2:
        return None
        
    # Adjust index to match the original `hosts` list (account for header and divider)
    return hosts[index - 2][0]

def detailed_scan(host_ip):
    """
    Performs and displays a detailed service/version scan on a single host.
    """
    print("\n" + "=" * 50)
    print(f"🔬 Running detailed port & service scan on {host_ip}...")
    print("=" * 50)
    nm = nmap.PortScanner()
    try:
        nm.scan(host_ip, arguments="-sV --top-ports 1000")
        if host_ip not in nm.all_hosts():
            print("Host seems to be down or not responding.")
            return
        for proto in nm[host_ip].all_protocols():
            print(f"\nProtocol: {proto.upper()}")
            print("PORT     STATE  SERVICE      VERSION")
            ports = sorted(nm[host_ip][proto].keys())
            for port in ports:
                state = nm[host_ip][proto][port]["state"]
                name = nm[host_ip][proto][port]["name"]
                product = nm[host_ip][proto][port]["product"]
                version = nm[host_ip][proto][port]["version"]
                port_info = f"{port:<9}{state:<7}{name:<13}"
                version_info = f"{product} {version}".strip()
                print(f"{port_info}{version_info}")
    except nmap.nmap.PortScannerError as e:
        print(f"🛑 Nmap scan error: {e}")
    except Exception as e:
        print(f"An unexpected error occurred during the detailed scan: {e}")


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("💡 Note: This script may need root privileges for best results.")
        print("   Consider running with 'sudo python3 net_scanner.py'\n")

    available_networks = get_network_interfaces()
    target_network, interface_ip = choose_network(available_networks)

    if target_network:
        discovered_hosts = discover_hosts(target_network)
        target_host = choose_host(discovered_hosts)

        if target_host:
            os.system("cls" if os.name == "nt" else "clear")
            detailed_scan(target_host)
        else:
            print("👋 No device selected. Exiting.")
