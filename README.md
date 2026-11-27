# 🔐 AES-128 Encryption & Decryption System

### 🎓 EECS 3216 – Digital Systems Engineering · 🏆 Tier A Project

[![Verilog](https://img.shields.io/badge/Verilog-HDL-8A2BE2?style=for-the-badge)](https://github.com/)
[![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![C/C++](https://img.shields.io/badge/C%2FC%2B%2B-00599C?style=for-the-badge&logo=c%2B%2B&logoColor=white)](https://isocpp.org/)
[![Raspberry Pi Pico 2 W](https://img.shields.io/badge/Raspberry%20Pi%20Pico%202%20W-A22846?style=for-the-badge&logo=raspberrypi&logoColor=white)](https://www.raspberrypi.com/)
[![Intel DE10-Lite](https://img.shields.io/badge/Intel-DE10--Lite-0071C5?style=for-the-badge&logo=intel&logoColor=white)](https://www.intel.com/)
[![AES-128](https://img.shields.io/badge/AES--128-CBC-FF6B6B?style=for-the-badge&logo=letsencrypt&logoColor=white)](https://csrc.nist.gov/publications/detail/fips/197/final)
[![Status](https://img.shields.io/badge/Status-In%20Progress-yellow?style=for-the-badge)]()

> **End-to-end symmetric cryptography system**: software AES-128 CBC encryption on a Raspberry Pi Pico 2 W, hardware AES-128 CBC decryption on an Intel DE10-Lite FPGA, wireless plaintext input, UART transport, and VGA display of ciphertext + recovered plaintext.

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
- [👥 Team](#-team)
- [📄 License](#-license)
- [🙏 Acknowledgements](#-acknowledgements)

---

## 🎯 Overview

This project implements a complete **AES-128 encryption and decryption pipeline** using two hardware platforms:

| Platform | Role | Language |
| :--- | :--- | :--- |
| 💻 **Computer** | User enters plaintext; sends over Wi-Fi | Python / Java |
| 🟣 **Raspberry Pi Pico 2 W** | Wi-Fi bridge + AES-128 CBC **software encryption** + PKCS#7 padding | C/C++ |
| 🧠 **Intel DE10-Lite FPGA** | AES-128 CBC **hardware decryption** + padding removal + UART + VGA | Verilog HDL |
| 🖥️ **VGA Monitor** | Displays ciphertext (hex) and recovered plaintext (ASCII) | — |

A **predefined 128-bit AES key** is hardcoded in both the Pico firmware and the FPGA Verilog design. The key is **never transmitted** over Wi-Fi or UART. The Pico generates a fresh **128-bit IV** for every encryption, and the FPGA uses that IV during CBC decryption of the first block.

The system demonstrates:
- 🔄 Software ↔ hardware cryptographic integration
- 📶 Wireless embedded communication
- 🔌 UART serial framing and data reconstruction
- 🖼️ Real-time VGA text rendering
- 🧪 NIST known-answer test vector validation

---

## 🧩 System Architecture

```mermaid
flowchart LR
    A["💻 Computer App<br/>Python / Java<br/>Plaintext input"] -- "📶 Wi-Fi" --> B["🟣 Raspberry Pi Pico 2 W<br/>AES-128 CBC Encryption<br/>PKCS#7 Padding<br/>IV Generation"]
    B -- "🔌 UART<br/>IV + Ciphertext" --> C["🧠 Intel DE10-Lite FPGA<br/>AES-128 CBC Decryption<br/>Key Expansion<br/>Padding Removal"]
    C -- "🖼️ VGA" --> D["🖥️ VGA Monitor<br/>Input: Ciphertext (hex)<br/>Output: Plaintext (ASCII)"]
