import ctypes
import os
import time
#from pathlib import Path

##SO_PATH = BASE_DIR / "network.so"

INET6_ADDRSTRLEN = 46


class PacketInfo(ctypes.Structure):
    _fields_ = [
        ("dir", ctypes.c_char * 4),
        ("ip_version", ctypes.c_int),
        ("proto", ctypes.c_int),
        ("src_ip", ctypes.c_char * INET6_ADDRSTRLEN),
        ("dst_ip", ctypes.c_char * INET6_ADDRSTRLEN),
        ("src_port", ctypes.c_uint16),
        ("dst_port", ctypes.c_uint16),
        ("pkt_len", ctypes.c_int),
    ]


lib = ctypes.CDLL('/usr/local/lib/network.so')
lib.sniffer_open.argtypes = []
lib.sniffer_open.restype = ctypes.c_int
lib.sniffer_next.argtypes = [ctypes.c_int, ctypes.POINTER(PacketInfo)]
lib.sniffer_next.restype = ctypes.c_int
lib.sniffer_close.argtypes = [ctypes.c_int]
lib.sniffer_close.restype = None


def build_port_process_map() -> dict[tuple[str, int], str]:
    """Повертає словник {('tcp'|'udp', локальний_порт): 'ім’я_процесу (pid)'}."""
    inode_to_proc: dict[str, str] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = entry
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue

        comm = pid
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as f:
                comm = f.read().strip()
        except OSError:
            pass

        for fd_name in fds:
            try:
                target = os.readlink(f"{fd_dir}/{fd_name}")
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                inode = target[8:-1]
                inode_to_proc[inode] = f"{comm} ({pid})"

    port_map: dict[tuple[str, int], str] = {}
    proc_net_files = [
        ("tcp", "/proc/net/tcp"),
        ("tcp", "/proc/net/tcp6"),
        ("udp", "/proc/net/udp"),
        ("udp", "/proc/net/udp6"),
    ]
    for kind, path in proc_net_files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                next(f, None)  # заголовок
                for line in f:
                    parts = line.split()
                    if len(parts) < 10:
                        continue
                    local_addr = parts[1]
                    inode = parts[9]
                    proc_label = inode_to_proc.get(inode)
                    if not proc_label:
                        continue
                    _, hex_port = local_addr.rsplit(":", 1)
                    try:
                        port = int(hex_port, 16)
                    except ValueError:
                        continue
                    port_map.setdefault((kind, port), proc_label)
        except OSError:
            continue

    return port_map


def main() -> None:
    fd = lib.sniffer_open()
    if fd < 0:
        raise PermissionError("Не вдалося відкрити AF_PACKET сокет. Запусти через sudo.")

    pkt = PacketInfo()
    port_map: dict[tuple[str, int], str] = {}
    last_refresh = 0.0

    try:
        while True:
            rc = lib.sniffer_next(fd, ctypes.byref(pkt))
            if rc < 0:
                print("Помилка читання сокета")
                break
            if rc == 0:
                continue

            direction = pkt.dir.decode("utf-8", errors="replace")
            src = pkt.src_ip.decode("utf-8", errors="replace")
            dst = pkt.dst_ip.decode("utf-8", errors="replace")

            proto_name = "TCP" if pkt.proto == 6 else ("UDP" if pkt.proto == 17 else str(pkt.proto))
            proc_str = ""

            if direction == "OUT" and pkt.proto in (6, 17) and pkt.src_port:
                kind = "tcp" if pkt.proto == 6 else "udp"
                now = time.monotonic()
                if (kind, pkt.src_port) not in port_map and (now - last_refresh) > 1.0:
                    port_map = build_port_process_map()
                    last_refresh = now
                proc_name = port_map.get((kind, pkt.src_port), "unknown")
                proc_str = f" | proc={proc_name}"

            if direction == "OUT":
                print(
                    f"[OUT] {proto_name} IPv{pkt.ip_version} "
                    f"{src}:{pkt.src_port} -> {dst}:{pkt.dst_port} (len={pkt.pkt_len}){proc_str}"
                )
            else:
                print(
                    f"[IN]  {proto_name} IPv{pkt.ip_version} "
                    f"{src}:{pkt.src_port} -> {dst}:{pkt.dst_port} (len={pkt.pkt_len})"
                )
    except KeyboardInterrupt:
        print("\nЗупинено.")
    finally:
        lib.sniffer_close(fd)


if __name__ == "__main__":
    main()
