import sys
import socket

def probe(ip, port, timeout_ms):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout_ms / 1000.0)
            result = s.connect_ex((ip, port))
            return result == 0
    except Exception:
        return False

def main():
    if len(sys.argv) < 3:
        print(f"usage: {sys.argv[0]} <host> <port[-port]> [timeout_ms]")
        return 1

    host = sys.argv[1]
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        print(f"can't resolve {host}")
        return 1

    port_arg = sys.argv[2]
    if "-" in port_arg:
        lo_str, hi_str = port_arg.split("-", 1)
        lo, hi = int(lo_str), int(hi_str)
    else:
        lo = hi = int(port_arg)

    timeout = int(sys.argv[3]) if len(sys.argv) > 3 else 300

    print(f"scanning {host} ({ip}) ports {lo}-{hi}\n")

    found = 0
    for p in range(lo, hi + 1):
        if probe(ip, p, timeout):
            try:
                service = socket.getservbyport(p, "tcp")
            except OSError:
                service = "???"
            print(f"  {p:5d}/tcp  open  {service}")
            found += 1

    s = "" if found == 1 else "s"
    print(f"\n{found} open port{s}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
