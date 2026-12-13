# Ognivo Pulse G1

Ognivo connects serial instruments to an Ethernet TCP endpoint. The gateway runs on an ESP32-S3 with W5500 Ethernet. Configure it over native USB, then use Ethernet to reach the instruments. On the first boot it requests an IPv4 address by DHCP and leaves both instrument ports disabled.

| Mode | Instrument port | Connection and behavior |
| --- | --- | --- |
| Transparent TCP client | RS-232 or RS-485 | Connects to a configured IPv4 address and port, forwards bytes in both directions and reconnects after disconnection. |
| Transparent TCP server | RS-232 or RS-485 | Accepts a connection from the configured peer IPv4 address and forwards bytes in both directions. |
| Modbus TCP to RTU | RS-485 | Accepts a configured peer and Unit ID (1–247), translates reads of coils, discrete inputs, holding registers and input registers (functions 01–04), and returns Modbus data or an exception. |

A raw session can start with up to 192 operator-supplied bytes and wait for up to 64 configured acknowledgment bytes before forwarding instrument traffic. For example, `identification_hex` set to `00a7ff` sends `00 a7 ff` on each new connection. Enter the exact identification required by the receiving system. The gateway's factory serial number and firmware version are available locally through USB `INFO`.

An optional reference poller reads the two measurements of a compatible SHT30-based Modbus module on RS-485 and writes them to the diagnostic UART. It shares the port with the Modbus server. Other Modbus instruments can be read by an external client using their manufacturer's register maps. The gateway's TCP protocols carry plaintext. Use them on a trusted instrument network.

## Connect and configure

The target is the 16 MB ESP32-S3-ETH board with W5500. The following are **ESP32 GPIO numbers**. Connect the instrument ports using suitable 3.3 V logic level RS-232 and half-duplex RS-485 transceivers. Check your carrier schematic before connecting instrument wiring.

| Interface | GPIO assignment |
| --- | --- |
| W5500 Ethernet | MOSI 11, MISO 12, SCLK 13, CS 14, reset 9, interrupt 10 |
| UART1 for RS-232 | TX 1, RX 2 |
| UART2 for RS-485 | TX 15, RX 16, direction (RTS) 17 |

Connect native USB to a computer, attach Ethernet to a network with DHCP, and serve the included configuration page locally. No web assets are downloaded at runtime.

```sh
python3 -m http.server 8765 --bind 127.0.0.1 --directory web
```

Open `http://127.0.0.1:8765/` in desktop Chrome or Edge, select **Connect via USB**, configure the port and choose **Save to device**. Restart the gateway to apply the saved settings. [USB setup, settings examples and recovery](docs/local-setup.md)

## Build and install

Use a host with Git, a C compiler, Python 3, Rust with rustup, and espup. The setup script installs ESP-IDF v5.4.5 and the Espressif Rust 1.97.0.0 toolchain for the ESP32-S3. Existing installations may be selected using `IDF_PATH`, `IDF_TOOLS_PATH` and the corresponding espup environment file.

```sh
./tools/setup.sh
./tools/build.sh
```

The build writes a merged USB provisioning image, the application image and a SHA-256 manifest in `dist/`. The following command provisions a **new or dedicated blank 16 MB board**. Replace `PORT` with its native USB serial port and run from the repository root in the ESP-IDF environment. A full provisioning image overwrites boot and configuration regions. Preserve existing settings and recovery images before servicing a commissioned board.

```sh
python -m esptool --chip esp32s3 --port PORT write_flash 0x0 "dist/ognivo-puls-g1-$(cat VERSION)-usb.bin"
```

## Verify

```sh
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
python3 tests/test_transport.py -v
IDF_PATH="${IDF_PATH:-$PWD/.local/esp-idf}" python3 tests/test_config.py -v
```

The transport tests run the firmware's C session code and Rust protocol implementation using POSIX TCP sockets and a simulated UART. The configuration tests use cJSON from the pinned ESP-IDF checkout. For the commissioning page, run `python3 tests/setup_ui_check.py` in an environment with Python Playwright and Chromium. That check exercises the page with a simulated Web Serial device.

`0.1.14-rc.1` is a release candidate. Before putting a board in service, check USB configuration across a reboot, DHCP, the TCP handshake with your receiver, actual RS-485 direction and timing at the selected baud rate, and recovery from a disconnected instrument. An extended powered run on the intended hardware is part of commissioning.

## References

- [Waveshare ESP32-S3-ETH hardware documentation](https://docs.waveshare.com/ESP32-S3-ETH)
- [Modbus application and serial line specifications](https://www.modbus.org/modbus-specifications)
- [ESP-IDF v5.4.5 USB Serial/JTAG guide](https://docs.espressif.com/projects/esp-idf/en/v5.4.5/esp32s3/api-guides/usb-serial-jtag-console.html)
