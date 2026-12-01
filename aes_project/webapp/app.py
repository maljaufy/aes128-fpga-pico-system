#!/usr/bin/env python3
"""One-page web UI for the Pico 2 W AES-128-CBC bridge (EECS 3216).

    1. Connect this computer to the Pico's Wi-Fi network (default: AESNetwork).
    2. python app.py                   then open http://127.0.0.1:5000

Python 3.8+ standard library only. This program holds no AES key and does no
encryption: the Pico encrypts, and later sends the frame to the DE10-Lite.
"""
import argparse
import html
import json
import re
import socket
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_PLAINTEXT = 255          # must match the firmware
PICO_PORT = 8080             # TCP_PORT in the firmware
PICO_IP = "192.168.42.1"     # the Pico's address on its own network
PICO_SSID = "AESNetwork"        # AP_SSID in the firmware
TIMEOUT_S = 6

pico_lock = threading.Lock()  # the Pico serves one client at a time


class PicoError(Exception):
    pass


def ask_pico(host, command):
    """Send one 'CMD:...' line to the Pico and return its one-line reply."""
    if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host):
        raise PicoError(f"Enter the Pico's IP address, normally {PICO_IP}.")
    deadline = time.monotonic() + TIMEOUT_S
    data = b""
    try:
        with pico_lock, socket.create_connection((host, PICO_PORT), timeout=TIMEOUT_S) as s:
            s.sendall(f"CMD:{command}\n".encode("ascii"))
            while b"\n" not in data and len(data) < 4096:
                s.settimeout(max(0.1, deadline - time.monotonic()))
                chunk = s.recv(1024)
                if not chunk:
                    break
                data += chunk
    except (OSError, UnicodeError) as e:
        raise PicoError(f"Cannot reach the Pico at {host}:{PICO_PORT}. Is this computer "
                        f"connected to the {PICO_SSID} Wi-Fi? ({e})") from e
    if b"\n" not in data:
        raise PicoError("The Pico closed the connection before replying in full.")
    return data.split(b"\n")[0].decode("ascii", "replace").strip()


def do_ping(req):
    reply = ask_pico(req["host"], "PING")
    if reply != "PONG":
        raise PicoError(f"Unexpected reply: {reply}")
    return {}


def do_encrypt(req):
    text = req["plaintext"]
    if not text:
        raise PicoError("Type some plaintext first.")
    if len(text) > MAX_PLAINTEXT:
        raise PicoError(f"The limit is {MAX_PLAINTEXT} characters.")
    bad = sorted({c for c in text if not " " <= c <= "~"})
    if bad:
        shown = " ".join(repr(c) for c in bad[:5])
        raise PicoError(f"The VGA display supports plain ASCII only. Remove: {shown}")
    # hex keeps leading, trailing and repeated spaces intact
    reply = ask_pico(req["host"], "ENCRYPT_ONLY," + text.encode("ascii").hex())
    m = re.fullmatch(r"OK:CT,([0-9A-F]{8}),([0-9A-F]{32}),((?:[0-9A-F]{32})+)", reply)
    if not m:
        if reply == "ERROR:UNKNOWN_COMMAND":
            raise PicoError("The Pico has old firmware. Flash the updated version.")
        raise PicoError(f"Encryption failed: {reply}")
    expected = (len(text) // 16 + 1) * 32
    if len(m[3]) != expected:
        raise PicoError("The ciphertext from the Pico has the wrong length.")
    return {"id": m[1], "iv": m[2], "ciphertext": m[3]}


def do_send(req):
    if not re.fullmatch(r"[0-9A-F]{8}", req["id"]):
        raise PicoError("Encrypt a message first.")
    reply = ask_pico(req["host"], "SEND_PENDING," + req["id"])
    if reply != "OK:SENT":
        raise PicoError(reply.replace("ERROR:", ""))
    return {}


ROUTES = {"/api/ping": do_ping, "/api/encrypt": do_encrypt, "/api/send": do_send}

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AES-128 CBC Sender</title>
<style>
  :root { --bg:#0f1720; --card:#18222e; --line:#2c3b4c; --text:#e7eef6; --dim:#93a4b7;
          --accent:#38bdf8; --ok:#4ade80; --bad:#f87171; }
  * { box-sizing:border-box; }
  body { margin:0; padding:24px 16px; background:var(--bg); color:var(--text);
         font:15px/1.5 system-ui, sans-serif; }
  main { max-width:720px; margin:0 auto; }
  h1 { font-size:22px; margin:0; }
  .sub { color:var(--dim); margin:2px 0 18px; }
  section { background:var(--card); border:1px solid var(--line); border-radius:10px;
            padding:16px; margin-bottom:14px; }
  label { display:block; font-weight:600; margin-bottom:6px; }
  input, textarea { width:100%; background:var(--bg); color:var(--text);
          border:1px solid var(--line); border-radius:7px; padding:10px;
          font:14px/1.5 ui-monospace, Consolas, monospace; }
  input:focus, textarea:focus { outline:2px solid var(--accent); border-color:transparent; }
  textarea { resize:vertical; }
  .row { display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap;
         color:var(--dim); font-size:13px; margin-top:6px; }
  .buttons { display:flex; gap:12px; margin-bottom:14px; }
  button { flex:1; padding:12px; border:0; border-radius:8px; font:600 16px system-ui, sans-serif;
           background:var(--accent); color:#04121c; cursor:pointer; }
  #send { background:var(--ok); }
  button:disabled { background:var(--line); color:var(--dim); cursor:not-allowed; }
  #status { min-height:24px; margin:0 0 14px; }
  .ok { color:var(--ok); } .bad { color:var(--bad); }
  #iv { margin-bottom:12px; }
</style>
</head>
<body>
<main>
  <h1>AES-128 CBC Sender</h1>
  <p class="sub">Computer &rarr; (__SSID__ Wi-Fi) &rarr; Pico 2 W &rarr; (UART) &rarr; DE10-Lite &rarr; VGA</p>

  <section>
    <label for="host">Pico 2 W IP address</label>
    <input id="host" value="__HOST__" placeholder="__IP__" spellcheck="false">
    <div class="row"><span id="link">Not checked</span><span>TCP port __PORT__</span></div>
  </section>

  <section>
    <label for="plain">Plaintext</label>
    <textarea id="plain" rows="4" maxlength="__MAX__" placeholder="Type your message"></textarea>
    <div class="row"><span>Plain ASCII, one line</span><span id="count">0 / __MAX__</span></div>
  </section>

  <div class="buttons">
    <button id="encrypt" disabled>Encrypt</button>
    <button id="send" disabled>Send</button>
  </div>
  <p id="status" role="status"></p>

  <section>
    <label for="iv">IV (from the Pico)</label>
    <input id="iv" readonly placeholder="Appears after Encrypt">
    <label for="cipher">Ciphertext (hex, one 16-byte block per line)</label>
    <textarea id="cipher" rows="8" readonly placeholder="Appears after Encrypt"></textarea>
    <div class="row"><span id="size"></span></div>
  </section>
</main>
<script>
const $ = id => document.getElementById(id);
let frameId = null;      // ID of the ciphertext on screen; null = nothing to send
let busy = false;

function say(text, kind) { $("status").textContent = text; $("status").className = kind || ""; }

function refresh() {
  $("count").textContent = $("plain").value.length + " / __MAX__";
  $("encrypt").disabled = busy || !$("plain").value || !$("host").value.trim();
  $("send").disabled = busy || !frameId;
  $("plain").readOnly = $("host").readOnly = busy;
}

function clearCipher() {
  frameId = null;
  $("iv").value = $("cipher").value = $("size").textContent = "";
}

async function api(path, body) {
  let r;
  try {
    r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" },
                            body: JSON.stringify(body) });
  } catch (e) { throw new Error("The Python app is not running."); }
  const data = await r.json();
  if (!data.ok) throw new Error(data.error);
  return data;
}

async function run(task) {
  busy = true; refresh();
  try { await task($("host").value.trim()); }
  catch (e) { say(e.message, "bad"); }
  busy = false; refresh();
}

$("encrypt").onclick = () => run(async host => {
  clearCipher(); say("Encrypting on the Pico...");
  const d = await api("/api/encrypt", { host, plaintext: $("plain").value });
  frameId = d.id;
  $("iv").value = d.iv;
  $("cipher").value = d.ciphertext.match(/.{32}/g).join("\n");
  const n = d.ciphertext.length / 32;
  $("size").textContent = n * 16 + " bytes, " + n + (n === 1 ? " block" : " blocks");
  say("Encrypted by the Pico. Nothing has been sent to the DE10 yet.", "ok");
});

$("send").onclick = () => run(async host => {
  say("Sending to the DE10...");
  try { await api("/api/send", { host, id: frameId }); }
  catch (e) { if (e.message.startsWith("Stale")) clearCipher(); throw e; }
  say("The Pico sent the frame over UART. Check the VGA monitor.", "ok");
});

$("plain").oninput = () => {
  const t = $("plain"), clean = t.value.replace(/[\r\n\t]+/g, " ");
  if (clean !== t.value) t.value = clean;
  if (frameId) { clearCipher(); say("Text changed. Click Encrypt again."); }
  refresh();
};
$("plain").onkeydown = e => { if (e.key === "Enter") e.preventDefault(); };

async function checkLink(quiet) {
  const host = $("host").value.trim(), el = $("link");
  if (quiet !== true) el.className = "";
  if (!host) { el.textContent = "Not checked"; return; }
  if (quiet !== true) el.textContent = "Checking...";
  let text = "Pico connected", kind = "ok";
  try { await api("/api/ping", { host }); }
  catch (e) { text = e.message; kind = "bad"; }
  if (host !== $("host").value.trim()) return;      // address changed meanwhile
  el.textContent = text; el.className = kind;
}

$("host").oninput = () => { clearCipher(); $("link").textContent = "Not checked";
                            $("link").className = ""; say(""); refresh(); };
$("host").onchange = () => checkLink();
refresh(); checkLink();
// keeps the indicator current as the computer joins or leaves the Pico's Wi-Fi
let checking = false;
setInterval(async () => {
  if (busy || checking) return;
  checking = true; await checkLink(true); checking = false;
}, 5000);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    default_host = PICO_IP

    def reply(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def local_request(self):
        """Reject requests addressed to any other host name (DNS rebinding)."""
        name = self.headers.get("Host", "").rsplit(":", 1)[0]
        return name in ("127.0.0.1", "localhost")

    def do_GET(self):
        if not self.local_request() or self.path != "/":
            return self.reply(404, "text/plain", b"Not found")
        page = (PAGE.replace("__MAX__", str(MAX_PLAINTEXT))
                    .replace("__PORT__", str(PICO_PORT))
                    .replace("__IP__", PICO_IP)
                    .replace("__SSID__", html.escape(PICO_SSID))
                    .replace("__HOST__", html.escape(self.default_host)))
        self.reply(200, "text/html; charset=utf-8", page.encode())

    def do_POST(self):
        action = ROUTES.get(self.path)
        # requiring JSON stops other web sites from posting here
        if (not action or not self.local_request()
                or self.headers.get("Content-Type") != "application/json"):
            return self.reply(404, "text/plain", b"Not found")
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= 8192:
                raise ValueError
            req = json.loads(self.rfile.read(length))
            if not isinstance(req, dict) or not all(isinstance(v, str) for v in req.values()):
                raise ValueError
            result = {"ok": True, **action(req)}
        except PicoError as e:
            result = {"ok": False, "error": str(e)}
        except (ValueError, KeyError):
            result = {"ok": False, "error": "Invalid request."}
        self.reply(200, "application/json", json.dumps(result).encode())

    def log_message(self, *args):
        pass                    # keep the terminal quiet


def main():
    ap = argparse.ArgumentParser(description="Web UI for the Pico AES bridge")
    ap.add_argument("--pico", default=PICO_IP, help="Pico IP address (default %(default)s)")
    ap.add_argument("--port", type=int, default=5000, help="local web port")
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    Handler.default_host = args.pico
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    url = f"http://127.0.0.1:{args.port}"
    print(f"Open {url}   (Ctrl+C to stop)")
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
