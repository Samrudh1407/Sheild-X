import socket
import threading
import time
import webview
from app import app


def find_free_port(default_port=5000) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", default_port)) != 0:
            return default_port
    # Separate socket instance prevents [WinError 10022] when port 5000 is busy
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_server(port: int, timeout: float = 10.0):
    start = time.time()
    while time.time() - start < timeout:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)


def run_flask(port: int):
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)


if __name__ == "__main__":
    port = find_free_port(5000)

    t = threading.Thread(target=run_flask, args=(port,), daemon=True)
    t.start()

    wait_for_server(port)

    webview.create_window(
        title="SHEILD-X // AI-Powered Cybersecurity & Threat Protection Platform",
        url=f"http://127.0.0.1:{port}",
        width=1220,
        height=840,
        min_size=(900, 640),
        background_color="#030307"
    )
    webview.start()
