
import os
import socket
import threading
import queue
import hashlib
import struct
import time
from dataclasses import dataclass
from tkinter import Tk, ttk, filedialog, messagebox, StringVar, Text, END

# =========================
# Protocol (simple & explicit)
# =========================
# All integers are big-endian.
# 1) Client connects
# 2) Server sends: b"FTv1"
# 3) Server sends: uint32 file_count
# 4) For each file:
#    - uint16 name_len
#    - bytes name (UTF-8)
#    - uint64 size
#    - uint16 sha_len (always 64 hex chars)
#    - bytes sha_hex (UTF-8)
#    - then raw file bytes in chunks until "size" is reached
#
# Client saves each file and verifies sha256.

MAGIC = b"FTv1"
CHUNK_SIZE = 64 * 1024  # 64 KB


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            h.update(chunk)
    return h.hexdigest()


def recvall(sock: socket.socket, n: int) -> bytes:
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Socket closed while receiving data.")
        data.extend(chunk)
    return bytes(data)


def send_u32(sock, v: int):
    sock.sendall(struct.pack("!I", v))


def send_u64(sock, v: int):
    sock.sendall(struct.pack("!Q", v))


def send_u16(sock, v: int):
    sock.sendall(struct.pack("!H", v))


def recv_u32(sock) -> int:
    return struct.unpack("!I", recvall(sock, 4))[0]


def recv_u64(sock) -> int:
    return struct.unpack("!Q", recvall(sock, 8))[0]


def recv_u16(sock) -> int:
    return struct.unpack("!H", recvall(sock, 2))[0]


def is_port_available_bind(port: int, host: str = "0.0.0.0") -> bool:
    """Check if we can bind server socket on this machine."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.close()
        return True
    except OSError:
        return False


def is_port_open_remote(ip: str, port: int, timeout: float = 1.5) -> bool:
    """Check if remote TCP port is connectable (client-side check)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


# =========================
# Thread-safe logger
# =========================
class GuiLogger:
    def __init__(self, text_widget: Text):
        self.text = text_widget
        self.q = queue.Queue()

    def log(self, msg: str):
        ts = time.strftime("%H:%M:%S")
        self.q.put(f"[{ts}] {msg}\n")

    def poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                self.text.insert(END, msg)
                self.text.see(END)
        except queue.Empty:
            pass


@dataclass
class FileMeta:
    name: str
    size: int
    sha256_hex: str
    path: str


# =========================
# Server worker
# =========================
class FileServer:
    def __init__(self, logger: GuiLogger, progress_cb):
        self.logger = logger
        self.progress_cb = progress_cb
        self._stop = threading.Event()
        self.thread = None
        self.sock = None
        self.files: list[FileMeta] = []
        self.port = None

    def set_files(self, paths: list[str]):
        metas = []
        for p in paths:
            if os.path.isfile(p):
                name = os.path.basename(p)
                size = os.path.getsize(p)
                metas.append(FileMeta(name=name, size=size, sha256_hex="", path=p))
        self.files = metas

    def start(self, port: int):
        if self.thread and self.thread.is_alive():
            self.logger.log("Server already running.")
            return

        if not self.files:
            self.logger.log("No files selected. Please choose file(s) first.")
            return

        self.port = port
        self._stop.clear()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self):
        self._stop.set()
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass
        self.logger.log("Server stop requested.")

    def _run(self):
        # Precompute SHA-256 so metadata is correct.
        self.logger.log(f"Preparing metadata for {len(self.files)} file(s)...")
        for i, fm in enumerate(self.files, start=1):
            self.logger.log(f"Hashing ({i}/{len(self.files)}): {fm.name}")
            fm.sha256_hex = sha256_file(fm.path)

        self.logger.log("Metadata ready. Starting server socket...")
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", self.port))
            srv.listen(1)
            self.sock = srv
        except OSError as e:
            self.logger.log(f"Server bind/listen failed: {e}")
            return

        self.logger.log(f"Server listening on 0.0.0.0:{self.port} (waiting for client)...")

        while not self._stop.is_set():
            try:
                srv.settimeout(1.0)
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            self.logger.log(f"Client connected from {addr[0]}:{addr[1]}")
            try:
                self._handle_client(conn, addr)
            except Exception as e:
                self.logger.log(f"Connection error: {e}")
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
                self.progress_cb(0)
                self.logger.log("Client disconnected. Back to waiting...")

        self.logger.log("Server stopped.")

    def _handle_client(self, conn: socket.socket, addr):
        # Send header + file count
        conn.sendall(MAGIC)
        send_u32(conn, len(self.files))
        self.logger.log(f"Response: Sent MAGIC and file_count={len(self.files)}")

        # Send each file sequentially
        for idx, fm in enumerate(self.files, start=1):
            name_bytes = fm.name.encode("utf-8")
            sha_bytes = fm.sha256_hex.encode("utf-8")

            # metadata
            send_u16(conn, len(name_bytes))
            conn.sendall(name_bytes)
            send_u64(conn, fm.size)
            send_u16(conn, len(sha_bytes))
            conn.sendall(sha_bytes)

            self.logger.log(f"Response: Sent metadata ({idx}/{len(self.files)}): "
                            f"name={fm.name}, size={fm.size} bytes, sha256={fm.sha256_hex[:12]}...")

            sent = 0
            with open(fm.path, "rb") as f:
                while sent < fm.size:
                    if self._stop.is_set():
                        raise RuntimeError("Server stopped during transfer.")
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    conn.sendall(chunk)
                    sent += len(chunk)
                    pct = int((sent / fm.size) * 100) if fm.size else 100
                    self.progress_cb(pct)
                    self.logger.log(f"Progress: {fm.name} {pct}% ({sent}/{fm.size})")

            self.progress_cb(100)
            self.logger.log(f"Response: Finished sending {fm.name}")

        self.logger.log("All files sent.")


# =========================
# Client worker
# =========================
class FileClient:
    def __init__(self, logger: GuiLogger, progress_cb, on_file_done_cb):
        self.logger = logger
        self.progress_cb = progress_cb
        self.on_file_done_cb = on_file_done_cb
        self.thread = None
        self._stop = threading.Event()

    def start(self, server_ip: str, port: int, save_dir: str):
        if self.thread and self.thread.is_alive():
            self.logger.log("Client already running.")
            return
        if not os.path.isdir(save_dir):
            self.logger.log("Save directory invalid.")
            return

        self._stop.clear()
        self.thread = threading.Thread(
            target=self._run, args=(server_ip, port, save_dir), daemon=True
        )
        self.thread.start()

    def stop(self):
        self._stop.set()
        self.logger.log("Client stop requested.")

    def _run(self, server_ip: str, port: int, save_dir: str):
        self.logger.log(f"Request: Connecting to {server_ip}:{port} ...")
        try:
            sock = socket.create_connection((server_ip, port), timeout=5.0)
        except OSError as e:
            self.logger.log(f"Connect failed: {e}")
            return

        with sock:
            try:
                magic = recvall(sock, 4)
                if magic != MAGIC:
                    raise ValueError("Invalid server MAGIC. Not our protocol.")
                file_count = recv_u32(sock)
                self.logger.log(f"Response: Connected. file_count={file_count}")

                for i in range(1, file_count + 1):
                    if self._stop.is_set():
                        raise RuntimeError("Client stopped by user.")

                    name_len = recv_u16(sock)
                    name = recvall(sock, name_len).decode("utf-8", errors="replace")
                    size = recv_u64(sock)
                    sha_len = recv_u16(sock)
                    sha_hex = recvall(sock, sha_len).decode("utf-8", errors="replace")

                    self.logger.log(f"Response: Metadata ({i}/{file_count}): "
                                    f"name={name}, size={size} bytes, sha256={sha_hex[:12]}...")

                    # Ensure unique filename if exists
                    out_path = os.path.join(save_dir, name)
                    base, ext = os.path.splitext(out_path)
                    k = 1
                    while os.path.exists(out_path):
                        out_path = f"{base} ({k}){ext}"
                        k += 1

                    received = 0
                    h = hashlib.sha256()
                    with open(out_path, "wb") as f:
                        while received < size:
                            if self._stop.is_set():
                                raise RuntimeError("Client stopped during download.")
                            to_read = min(CHUNK_SIZE, size - received)
                            chunk = recvall(sock, to_read)
                            f.write(chunk)
                            h.update(chunk)
                            received += len(chunk)

                            pct = int((received / size) * 100) if size else 100
                            self.progress_cb(pct)
                            self.logger.log(f"Progress: {name} {pct}% ({received}/{size})")

                    self.progress_cb(100)
                    got = h.hexdigest()
                    if got.lower() != sha_hex.lower():
                        self.logger.log(f"ERROR: SHA-256 mismatch for {name}")
                        self.logger.log(f"  expected: {sha_hex}")
                        self.logger.log(f"  got     : {got}")
                        # keep file but mark as corrupted
                        bad_path = out_path + ".CORRUPT"
                        try:
                            os.replace(out_path, bad_path)
                            out_path = bad_path
                        except Exception:
                            pass
                    else:
                        self.logger.log(f"OK: Verified SHA-256 for {name}")

                    self.on_file_done_cb(out_path)

                self.logger.log("All files received.")
            except Exception as e:
                self.logger.log(f"Transfer error: {e}")
            finally:
                self.progress_cb(0)


# =========================
# GUI
# =========================
class App:
    def __init__(self, root: Tk):
        self.root = root
        root.title("LAN File Transfer (Server/Client) - Python 3")
        root.geometry("980x650")

        self.tab = ttk.Notebook(root)
        self.tab.pack(fill="both", expand=True, padx=10, pady=10)

        # Shared log area
        log_frame = ttk.Frame(root)
        log_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        ttk.Label(log_frame, text="Log aktivitas").pack(anchor="w")
        self.log_text = Text(log_frame, height=14)
        self.log_text.pack(fill="both", expand=True)

        self.logger = GuiLogger(self.log_text)

        # progress
        prog_frame = ttk.Frame(root)
        prog_frame.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Label(prog_frame, text="Progress").pack(side="left")
        self.progress = ttk.Progressbar(prog_frame, maximum=100)
        self.progress.pack(side="left", fill="x", expand=True, padx=10)

        # Tabs
        self._build_server_tab()
        self._build_client_tab()

        self.server = FileServer(self.logger, self.set_progress)
        self.client = FileClient(self.logger, self.set_progress, self.on_file_done)

        self.selected_files: list[str] = []
        self.save_dir = ""

        # poll log queue
        self._tick()

    def _tick(self):
        self.logger.poll()
        self.root.after(100, self._tick)

    def set_progress(self, pct: int):
        # Called from worker threads. Use after() to be safe for Tk.
        self.root.after(0, lambda: self.progress.configure(value=pct))

    # -------- Server tab --------
    def _build_server_tab(self):
        frame = ttk.Frame(self.tab)
        self.tab.add(frame, text="Server")

        self.server_port = StringVar(value="5001")

        row1 = ttk.Frame(frame)
        row1.pack(fill="x", pady=8, padx=8)
        ttk.Label(row1, text="Port:").pack(side="left")
        ttk.Entry(row1, textvariable=self.server_port, width=10).pack(side="left", padx=6)

        ttk.Button(row1, text="Cek port tersedia",
                   command=self.check_server_port).pack(side="left", padx=6)

        row2 = ttk.Frame(frame)
        row2.pack(fill="x", pady=8, padx=8)
        ttk.Button(row2, text="Pilih file (bisa banyak)",
                   command=self.pick_files).pack(side="left")

        self.file_list_label = ttk.Label(row2, text="(belum ada file dipilih)")
        self.file_list_label.pack(side="left", padx=10)

        row3 = ttk.Frame(frame)
        row3.pack(fill="x", pady=8, padx=8)
        ttk.Button(row3, text="Start Server",
                   command=self.start_server).pack(side="left")
        ttk.Button(row3, text="Stop Server",
                   command=self.stop_server).pack(side="left", padx=8)

        hint = ttk.Label(
            frame,
            text="Catatan: Server akan mengirim semua file yang dipilih secara berurutan saat client terhubung."
        )
        hint.pack(anchor="w", padx=8, pady=8)

    def check_server_port(self):
        try:
            port = int(self.server_port.get())
            ok = is_port_available_bind(port)
            if ok:
                self.logger.log(f"Port {port} tersedia untuk server (bind OK).")
            else:
                self.logger.log(f"Port {port} TIDAK tersedia (sudah dipakai / diblok).")
        except ValueError:
            self.logger.log("Port tidak valid (harus angka).")

    def pick_files(self):
        paths = filedialog.askopenfilenames(title="Pilih file untuk dikirim")
        if not paths:
            return
        self.selected_files = list(paths)
        self.server.set_files(self.selected_files)
        shown = ", ".join(os.path.basename(p) for p in self.selected_files[:3])
        more = "" if len(self.selected_files) <= 3 else f" (+{len(self.selected_files)-3} lainnya)"
        self.file_list_label.configure(text=f"{shown}{more}")
        self.logger.log(f"Selected {len(self.selected_files)} file(s).")

    def start_server(self):
        try:
            port = int(self.server_port.get())
        except ValueError:
            messagebox.showerror("Error", "Port harus angka.")
            return
        self.server.start(port)

    def stop_server(self):
        self.server.stop()

    # -------- Client tab --------
    def _build_client_tab(self):
        frame = ttk.Frame(self.tab)
        self.tab.add(frame, text="Client")

        self.client_ip = StringVar(value="192.168.1.10")
        self.client_port = StringVar(value="5001")
        self.client_save = StringVar(value="")

        row1 = ttk.Frame(frame)
        row1.pack(fill="x", pady=8, padx=8)
        ttk.Label(row1, text="Server IP:").pack(side="left")
        ttk.Entry(row1, textvariable=self.client_ip, width=18).pack(side="left", padx=6)

        ttk.Label(row1, text="Port:").pack(side="left", padx=(20, 0))
        ttk.Entry(row1, textvariable=self.client_port, width=10).pack(side="left", padx=6)

        ttk.Button(row1, text="Cek port (remote)",
                   command=self.check_client_port).pack(side="left", padx=6)

        row2 = ttk.Frame(frame)
        row2.pack(fill="x", pady=8, padx=8)
        ttk.Label(row2, text="Folder simpan:").pack(side="left")
        ttk.Entry(row2, textvariable=self.client_save, width=50).pack(side="left", padx=6)
        ttk.Button(row2, text="Browse...",
                   command=self.pick_save_dir).pack(side="left", padx=6)

        row3 = ttk.Frame(frame)
        row3.pack(fill="x", pady=8, padx=8)
        ttk.Button(row3, text="Connect & Download",
                   command=self.start_client).pack(side="left")
        ttk.Button(row3, text="Stop",
                   command=self.stop_client).pack(side="left", padx=8)

        hint = ttk.Label(
            frame,
            text="Catatan: Pastikan firewall mengizinkan koneksi. Di macOS, izinkan 'python' menerima koneksi masuk."
        )
        hint.pack(anchor="w", padx=8, pady=8)

    def check_client_port(self):
        ip = self.client_ip.get().strip()
        try:
            port = int(self.client_port.get())
        except ValueError:
            self.logger.log("Port tidak valid (harus angka).")
            return
        self.logger.log(f"Checking remote {ip}:{port} ...")
        ok = is_port_open_remote(ip, port)
        if ok:
            self.logger.log(f"Remote port {ip}:{port} TERBUKA (connect OK).")
        else:
            self.logger.log(f"Remote port {ip}:{port} tidak bisa di-connect (server belum jalan / diblok).")

    def pick_save_dir(self):
        d = filedialog.askdirectory(title="Pilih folder untuk menyimpan file")
        if not d:
            return
        self.client_save.set(d)
        self.logger.log(f"Save directory set: {d}")

    def start_client(self):
        ip = self.client_ip.get().strip()
        try:
            port = int(self.client_port.get())
        except ValueError:
            messagebox.showerror("Error", "Port harus angka.")
            return
        save_dir = self.client_save.get().strip()
        if not save_dir:
            messagebox.showerror("Error", "Pilih folder simpan dulu.")
            return
        self.client.start(ip, port, save_dir)

    def stop_client(self):
        self.client.stop()

    def on_file_done(self, path: str):
        # Called from worker thread; marshal to GUI thread.
        def _ui():
            self.logger.log(f"Saved: {path}")
            # On macOS, open file with default app:
            try:
                if os.name == "posix":
                    # macOS uses 'open'
                    os.system(f'open "{path}"')
                    self.logger.log(f"Action: Opened file with default app: {os.path.basename(path)}")
            except Exception as e:
                self.logger.log(f"Could not open file automatically: {e}")

        self.root.after(0, _ui)


def main():
    root = Tk()
    # Use native theme when available
    try:
        style = ttk.Style()
        style.theme_use("aqua")
    except Exception:
        pass
    app = App(root)
    root.protocol("WM_DELETE_WINDOW", root.destroy)
    root.mainloop()


if __name__ == "__main__":
    main()
