# 🔐 AES-128 Encryption & Decryption System

### 🎓 EECS 3216 – Digital Systems Engineering · 🏆 Tier A Project

[![Verilog](https://img.shields.io/badge/Verilog-HDL-8A2BE2?style=for-the-badge)](https://github.com/)
[![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![C/C++](https://img.shields.io/badge/C%2FC%2B%2B-00599C?style=for-the-badge&logo=c%2B%2B&logoColor=white)](https://isocpp.org/)
[![Raspberry Pi Pico 2 W](https://img.shields.io/badge/Raspberry%20Pi%20Pico%202%20W-A22846?style=for-the-badge&logo=raspberrypi&logoColor=white)](https://www.raspberrypi.com/)
[![Intel DE10-Lite](https://img.shields.io/badge/Intel-DE10--Lite-0071C5?style=for-the-badge&logo=intel&logoColor=white)](https://www.intel.com/)
[![AES-128](https://img.shields.io/badge/AES--128-CBC-FF6B6B?style=for-the-badge&logo=letsencrypt&logoColor=white)](https://csrc.nist.gov/publications/detail/fips/197/final)
[![Status](https://img.shields.io/badge/Status-In%20Progress-yellow?style=for-the-badge)]()

> **End-to-end symmetric cryptography system**: software AES-128 CBC encryption on a Raspberry Pi Pico 2 W, hardware AES-128 CBC decryption on an Intel DE10-Lite FPGA, wireless plaintext input from a web page, UART transport, and VGA display of ciphertext + recovered plaintext.

---

## 📑 Table of Contents

- [🎯 Overview](#-overview)
- [🧩 System Architecture](#-system-architecture)
- [✨ Features](#-features)
- [📁 Repository Structure](#-repository-structure)
- [🛠️ Hardware Requirements](#️-hardware-requirements)
- [💻 Software Requirements](#-software-requirements)
- [🚀 Getting Started](#-getting-started)
- [🔐 AES-128 CBC Details](#-aes-128-cbc-details)
- [📡 UART Frame Format](#-uart-frame-format)
- [🖼️ VGA Display](#️-vga-display)
- [🧪 Testing & Verification](#-testing--verification)
- [🗺️ Roadmap](#️-roadmap)
- [👥 Contributors](#-contributors)
- [📄 License](#-license)
- [🙏 Acknowledgements](#-acknowledgements)

---

## 🎯 Overview

This project implements an **AES-128 encryption and decryption pipeline** across two hardware platforms:

| Platform | Role | Language |
| :--- | :--- | :--- |
| 💻 **Computer** | Web page for typing plaintext, viewing ciphertext and sending it | Python (HTML/JavaScript page) |
| 🟣 **Raspberry Pi Pico 2 W** | Wi-Fi access point + AES-128 CBC **software encryption** + PKCS#7 padding + UART framing | C/C++ |
| 🧠 **Intel DE10-Lite FPGA** | UART reception + AES-128 CBC **hardware decryption** + padding removal + VGA | Verilog HDL |
| 🖥️ **VGA Monitor** | Displays ciphertext (hex) and recovered plaintext (ASCII) | — |

A **predefined 128-bit AES key** is hardcoded in both the Pico firmware and the FPGA Verilog design. The key is **never transmitted** over Wi-Fi or UART. The Pico generates a fresh **128-bit IV** for every encryption, and the FPGA uses that IV during CBC decryption of the first block.

The system demonstrates:
- 🔄 Software ↔ hardware cryptographic integration
- 📶 Wireless embedded communication
- 🔌 UART serial framing and data reconstruction
- 🖼️ Real-time VGA text rendering
- 🧪 Verification against NIST test vectors

---

## 🧩 System Architecture

```mermaid
flowchart LR
    A["💻 Computer / Laptop<br/>Python web app<br/>Encrypt and Send buttons"] <-- "📶 Wi-Fi (PicoAES)<br/>Plaintext / IV + Ciphertext" --> B["🟣 Raspberry Pi Pico 2 W<br/>AES-128 CBC Encryption<br/>PKCS#7 Padding<br/>IV Generation"]
    B -- "🔌 UART<br/>IV + Ciphertext" --> C["🧠 Intel DE10-Lite FPGA<br/>AES-128 CBC Decryption<br/>Key Expansion<br/>Padding Removal"]
    C -- "🖼️ VGA" --> D["🖥️ VGA Monitor<br/>Ciphertext (hex)<br/>Plaintext (ASCII)"]
```

### Data flow

1. The computer joins the Pico's Wi-Fi network.
2. **Encrypt**: the web app sends the plaintext to the Pico, which encrypts it and returns the IV and ciphertext. Nothing goes to the FPGA yet.
3. **Send**: the Pico transmits that same IV and ciphertext to the FPGA over UART.
4. The FPGA checks the frame, decrypts it, removes the padding and displays the result.

---

## ✨ Features

### 💻 Web app
- One page with a plaintext box, **Encrypt** and **Send** buttons, and IV and ciphertext boxes
- Connection indicator that updates as the computer joins or leaves the Pico's network
- Outdated ciphertext is cleared when the text changes
- Python standard library only; the app holds no AES key

### 🟣 Pico 2 W firmware
- Hosts its own Wi-Fi network (`PicoAES`), so no router or internet is needed
- AES-128 CBC encryption with PKCS#7 padding and a random IV per message
- Message ID check so that only the ciphertext you were shown is sent
- Debug commands over USB serial and TCP, plus a heartbeat LED
- Core 0 handles Wi-Fi and TCP; core 1 handles serial commands

### 🧠 FPGA design
- UART receiver and frame parser with length, checksum, timeout and framing checks
- Iterative AES-128 inverse cipher with hardware key expansion
- CBC control FSM and PKCS#7 validation and removal
- 640×480 VGA text display
- Single 25 MHz clock domain

---

## 📁 Repository Structure

```text
.
├── README.md
├── webapp/
│   └── app.py                   # Web page served on the computer
├── firmware/
│   └── aes_bridge_firmware.ino  # Pico access point, encryption, UART
├── src/
│   ├── top_module.v             # FPGA top level
│   ├── uart_rx.v                # UART receiver
│   ├── frame_parser.v           # Frame checks and buffering
│   ├── aes_datapath.v           # Inverse AES round
│   ├── aes_sbox.v               # S-box and inverse S-box
│   ├── aes_key_expand.v         # Key schedule
│   ├── aes_cbc_control.v        # Decryption FSM, CBC, PKCS#7 check
│   ├── byte_ram.v               # Ciphertext and plaintext buffers
│   ├── vga_controller.v         # VGA timing (from Lab 5)
│   ├── vga_text.v               # Text display
│   ├── font_rom.v               # Character glyphs
│   └── io_helpers.v             # LED stretch, 7-segment decoder
├── sim/
│   ├── tb_top_module.v          # Self-checking testbench
│   └── pll_sim.v                # PLL stand-in for simulation only
├── de10_lite_pins.qsf           # Pin assignments
└── top_module.sdc               # Timing constraints
```

---

## 🛠️ Hardware Requirements

| Item | Notes |
| :--- | :--- |
| Raspberry Pi Pico 2 W | Encryption and Wi-Fi |
| Terasic DE10-Lite | Intel MAX 10 `10M50DAF484C7G` |
| VGA monitor and cable | 640×480 at about 60 Hz |
| 2 jumper wires | UART signal and ground |
| USB cables | Power and programming |
| Computer with Wi-Fi | Runs the web app |

---

## 💻 Software Requirements

- [Arduino IDE](https://www.arduino.cc/en/software) with the [arduino-pico core](https://github.com/earlephilhower/arduino-pico)
- Intel Quartus Prime with MAX 10 device support
- ModelSim or Questa (optional, for simulation)
- Python 3.8 or newer; no extra packages
- A web browser

---

## 🚀 Getting Started

### 1️⃣ Flash the Pico 2 W
1. Install the arduino-pico core and select the **Raspberry Pi Pico 2W** board.
2. Open `firmware/aes_bridge_firmware.ino`. If the Arduino IDE asks to move it into a folder of the same name, accept.
3. Change `AP_PASSWORD` (at least 8 characters). **Do not commit your real password.**
4. Upload. The serial monitor (115200 baud) reports when `PicoAES` is ready.

If you change `AP_SSID`, also change `PICO_SSID` in `webapp/app.py`.

### 2️⃣ Build the FPGA design
1. Create a Quartus project: device `10M50DAF484C7G`, top-level entity `top_module`.
2. Add every file in `src/`, plus `top_module.sdc`. Do **not** add anything in `sim/`.
3. Add the PLL, which is not in this repository. Reuse the Lab 5 `pll`, or create ALTPLL in the IP Catalog: name `pll`, input `inclk0` 50 MHz, output `c0` 25 MHz (25.175 MHz also works), no `areset` or `locked` ports.
4. Choose **Assignments → Import Assignments** and select `de10_lite_pins.qsf`.
5. Compile, check the Timing Analyzer for failures, then program the board.

### 3️⃣ Wire the boards

| Pico 2 W | DE10-Lite JP1 header |
| :--- | :--- |
| GP0 (pin 1) | Pin 1 (`GPIO[0]`) |
| GND (pin 3) | Pin 12 (GND) |

> ⚠️ Both boards use 3.3 V signals. Do not connect their power pins together.

### 4️⃣ Run the system
1. Power both boards and connect the VGA monitor.
2. Join the `PicoAES` Wi-Fi on your computer. Stay connected if it warns of no internet.
3. Start the web app (use `python3` on macOS or Linux):
   ```bash
   python webapp/app.py
   ```
4. The page opens at `http://127.0.0.1:5000`. Wait for **Pico connected**.
5. Type a message and click **Encrypt**.
6. Check the IV and ciphertext, then click **Send**.
7. Read the recovered plaintext on the VGA monitor.

Options: `--pico ADDRESS` (default `192.168.42.1`), `--port NUMBER` (local web port), `--no-browser`.

> ℹ️ "Sent" means the Pico wrote the frame to UART. The FPGA sends no acknowledgement.

### 💡 Board indicators

| Output | Meaning |
| :--- | :--- |
| Pico LED | Blinking heartbeat |
| LEDR0 | Receiving (held at least 200 ms) |
| LEDR1 | Decrypting (held at least 200 ms) |
| LEDR2 | Done |
| LEDR3 | Error; the VGA status line gives the reason |
| HEX0 | Rounds completed in the last block (`A` = 10) |
| KEY0 | Reset |

### 🔧 Debug commands
Type these in the serial monitor, or send them over TCP port 8080 as `CMD:<command>` followed by a newline.

| Command | Action |
| :--- | :--- |
| `PING`, `INFO`, `HELP` | Basic checks |
| `STATUS` | Access point state, IP address, encryption count |
| `KEY_HASH` | Hash of the Pico's key |
| `ENCRYPT,<text>` | Encrypt and send immediately |
| `ENCRYPT_HEX,<hex>` | Same, with hex input |
| `ENCRYPT_ONLY,<hex>` | Encrypt and hold; returns ID, IV and ciphertext |
| `SEND_PENDING,<id>` | Send the held message |

A TCP line without `CMD:` is encrypted and sent immediately.

### 🩺 Troubleshooting

| Problem | Check |
| :--- | :--- |
| Page cannot reach the Pico | Computer is on `PicoAES`; VPN is off |
| "Stale ciphertext" | Click **Encrypt** again |
| Nothing changes after **Send** | UART signal and ground wiring |
| Checksum or framing errors | Common ground, PLL frequency, loose wires |
| Blank monitor | PLL output, VGA cable, imported pin assignments |

---

## 🔐 AES-128 CBC Details

| Parameter | Value |
| :--- | :--- |
| Block size | 128 bits |
| Key size | 128 bits, fixed |
| Rounds | 10 |
| Mode | CBC |
| Padding | PKCS#7 |
| IV | 16 bytes, new for every encryption |
| Message length | 1 to 255 bytes |

**Encryption (Pico):** pad → generate IV → XOR each block with the IV or previous ciphertext → AES encrypt.

**Decryption (FPGA):**
1. Expand the key into 11 round keys.
2. For each block, add round key 10, run 9 inverse rounds (InvShiftRows, InvSubBytes, AddRoundKey, InvMixColumns), then a final round without InvMixColumns.
3. XOR the result with the IV or previous ciphertext block.
4. Validate and remove the PKCS#7 padding.

**Key:** `AES_KEY` in the firmware and in `src/top_module.v` must match byte for byte. The first byte is the most significant in Verilog.

> ⚠️ **Demonstration only.** The key is the public NIST example key. Plaintext travels from the computer to the Pico inside the password-protected Wi-Fi network with no extra encryption, and anyone who joins that network can send commands. Messages are not authenticated.

---

## 📡 UART Frame Format

**Settings:** 115200 baud, 8N1, Pico → FPGA.

| Field | Bytes | Notes |
| :--- | :--- | :--- |
| Start marker | 2 | `AA 55` |
| Plaintext length | 2 | Big-endian |
| IV | 16 | |
| Ciphertext length | 2 | Big-endian; multiple of 16, at most 256 |
| Ciphertext | 16 to 256 | |
| Checksum | 1 | XOR of the IV and ciphertext bytes |

The FPGA rejects a frame for a bad length, bad checksum, 50 ms gap, UART framing error or bad padding. After an error, the line must be quiet for 1 ms before the next frame. The checksum does not cover the length fields, which are range-checked instead.

---

## 🖼️ VGA Display

The 640×480 screen shows 80×30 characters:

```text
EECS 3216  AES-128 CBC DECRYPTION ON DE10-LITE

STATUS: DONE - PADDING OK

IV (HEX):
      <32 hex characters>

CIPHERTEXT (HEX):
      <block 1>  <block 2>
      ... two blocks per line

PLAINTEXT (ASCII):
      <recovered message, 64 characters per line>

KEY0: RESET
```

| Status | Meaning |
| :--- | :--- |
| `WAITING FOR DATA` | No frame since reset |
| `RECEIVING` | Frame in progress |
| `DECRYPTING` | AES running |
| `DONE - PADDING OK` | Plaintext is displayed |
| `ERROR - ...` | Bad length, bad checksum, timeout, UART framing or bad padding |

Non-printable bytes are shown as `.`.

---

## 🧪 Testing & Verification

| Test | Method | Result |
| :--- | :--- | :--- |
| Firmware AES encryption | NIST CBC-AES128 vector, firmware built on a computer | ✅ Passed |
| Web app Encrypt and Send flow | Browser test with stubbed Wi-Fi and UART | ✅ Passed |
| FPGA decryption (1 to 255 bytes) | Custom Python Verilog simulator | ✅ Passed |
| NIST CBC-AES128 decryption | Custom simulator | ✅ Passed |
| Error handling and recovery | Custom simulator | ✅ Passed |
| VGA text output | Custom simulator | ✅ Passed |
| `tb_top_module` testbench | ModelSim / Questa | ⏳ Pending |
| Firmware compile and access point | arduino-pico on a Pico 2 W | ⏳ Pending |
| Synthesis and timing | Quartus Prime | ⏳ Pending |
| End-to-end demo | Real hardware | ⏳ Pending |

The custom simulator and stubbed test programs are not part of this repository.

**Run the testbench:** compile `src/*.v` and `sim/*.v`, simulate `tb_top_module`, then `run -all`. It checks one two-block message and one bad checksum. Expected output: `ALL TESTS PASSED`.

---

## 🗺️ Roadmap

- [x] Pico firmware: encryption, padding, IV and UART framing
- [x] Pico Wi-Fi access point
- [x] Python web app
- [x] Verilog: UART, AES-CBC decryption and VGA
- [x] Software and simulation tests
- [ ] Compile and test the firmware on the Pico 2 W
- [ ] Quartus build and timing analysis
- [ ] Run the ModelSim testbench
- [ ] End-to-end hardware test
- [ ] Final demonstration

---

## 👥 Contributors

Focus areas follow the task allocation in the project proposal.

| Name | Focus Area |
| :--- | :--- |
| **Caleb Jones** | 🧮 AES datapath: inverse transformations and verification |
| **Marwan Al-Jaufy** | 🎛️ AES control: key schedule, CBC and padding FSM, testbenches |
| **Mahdiar Parizi** | 📶 Wireless and UART: Pico firmware, framing, FPGA receiver |
| **Abdulkadir Ahmed** | 🖥️ VGA and integration: display, synthesis and board testing |

---

## 📄 License

No license has been chosen for this repository yet. Third-party components keep their own licenses, listed below.

---

## 🙏 Acknowledgements

- Firmware AES encryption is based on [tiny-AES-c](https://github.com/kokke/tiny-AES-c) (MIT License).
- `vga_controller.v` is the Lab 5 course file (compiled by M. Hildebrand, 2018).
- Character glyphs come from the X11 `screen8x16` font; its license is in `src/font_rom.v`.
- AES follows [FIPS-197](https://csrc.nist.gov/publications/detail/fips/197/final); CBC test vectors come from NIST SP 800-38A.
