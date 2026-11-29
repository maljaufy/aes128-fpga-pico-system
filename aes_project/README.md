# AES-128 CBC: Computer -> (Wi-Fi) -> Pico 2 W -> (UART) -> DE10-Lite -> VGA

| Link | What happens | Code |
|---|---|---|
| Computer | Web page; no AES key and no encryption here | webapp/app.py |
| Wi-Fi | Computer joins the Pico's network `PicoAES`; TCP to 192.168.42.1:8080 | both |
| Pico 2 W | Encrypt shows IV and ciphertext on the computer; Send releases that frame | firmware/ |
| UART | GP0 -> GPIO[0], 115200 8N1, plus common ground | firmware/, src/uart_rx.v |
| DE10-Lite | Checks the frame, decrypts, removes padding | src/ |
| VGA | Status, IV, ciphertext, plaintext | src/vga_text.v |

## Run it
1. Change `AP_PASSWORD` in the firmware, then flash the Pico.
2. Build and program the DE10-Lite (below). Wire the boards and connect the monitor.
3. Join the `PicoAES` Wi-Fi on the computer.
4. `python webapp/app.py`, type a message, click Encrypt, then Send.

## Files
| File | Contents |
|---|---|
| src/top_module.v | Top level, pins, wiring |
| src/uart_rx.v, src/frame_parser.v | Serial reception and frame checks |
| src/aes_datapath.v, src/aes_sbox.v | InvShiftRows, InvSubBytes, InvMixColumns, AddRoundKey |
| src/aes_key_expand.v, src/aes_cbc_control.v | Key schedule, CBC FSM, PKCS#7 check |
| src/vga_controller.v | Unchanged from Lab 5 |
| src/vga_text.v, src/font_rom.v | Text screen (replaces vga_lab5.v) |
| src/byte_ram.v, src/io_helpers.v | Buffers, LED stretch, 7-segment |
| firmware/aes_bridge_firmware.ino | Pico firmware: access point, encryption, UART |
| webapp/app.py | Web page served on the computer (Python 3.8+) |

## Build in Quartus
1. New project, device 10M50DAF484C7G, top-level entity `top_module`.
2. Add every file in `src/`, plus `top_module.sdc`. Do not add anything in `sim/`.
3. Add the PLL (not included in the Lab 5 zip). Reuse your Lab 5 `pll.qip`, or create
   ALTPLL in the IP Catalog: name `pll`, input `inclk0` 50 MHz, output `c0` 25 MHz
   (25.175 MHz also works), no `areset` or `locked` ports.
4. Assignments > Import Assignments > `de10_lite_pins.qsf`.
5. Compile, check the Timing Analyzer for failures, program the board.

## Wiring
| Pico 2 W | DE10-Lite JP1 |
|---|---|
| GP0 (pin 1) | pin 1 = GPIO[0] |
| GND (pin 3) | pin 12 = GND |

Both sides are 3.3 V. Do not connect either 5 V or 3.3 V power pins between the boards.

## What you should see
| Output | Meaning |
|---|---|
| LEDR0 | receiving |
| LEDR1 | decrypting (stretched to 200 ms so it is visible) |
| LEDR2 | done |
| LEDR3 | error; the VGA status line says which |
| HEX0 | rounds completed in the last block (A = 10) |
| KEY0 | reset |

## Limits
- Up to 255 plaintext bytes (256 bytes of ciphertext). Non-printable bytes show as `.`.
- A frame is rejected for: bad length, bad checksum, a 50 ms gap, UART framing, bad padding.
  After an error the line must be quiet for 1 ms before the next frame.
- The checksum does not cover the two length fields; they are range and consistency checked.
- The key is the `AES_KEY` parameter in `top_module.v` and must match the firmware.

## Simulation
ModelSim/Questa: compile `src/*.v` and `sim/*.v`, simulate `tb_top_module`, `run -all`.
Expected output: `ALL TESTS PASSED`.
