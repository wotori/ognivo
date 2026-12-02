# Ognivo Pulse G1

Ognivo Pulse G1 connects serial meters, sensors, and controllers to Ethernet networks. It provides transparent RS-232 and RS-485 access, bridges Modbus TCP to Modbus RTU, and lets installers configure the gateway in a browser. Operators can manage multiple gateways and roll out signed firmware from a self-hosted Fleet Console.

The firmware uses Rust and ESP-IDF. The reference prototype is a Waveshare ESP32-S3-ETH-M with 16 MB of flash, 8 MB of PSRAM, a W5500 Ethernet controller, and external RS-232 and RS-485 transceivers. The firmware model ID is `ognivo-puls-g1`.

## What it does

| Area | Capabilities |
| --- | --- |
| **Serial and Modbus** | Independent RS-232 and RS-485 settings, transparent TCP client and server modes, read-only serial mirroring, and Modbus TCP-to-RTU with limits on unit IDs, write functions, and register ranges. |
| **Instrument connections** | Up to eight TCP profiles and up to eight ordered server addresses per client profile. Active profiles share an eight-socket budget. A client reserves one socket and a server reserves two. Profiles can use UTC schedules, configurable frame boundaries, and a binary identification preamble with an optional expected reply. Direct TCP is intended for trusted instrument networks. |
| **Local setup** | An embedded HTTPS configurator for network and serial settings, JSON configuration import and export, diagnostics, and firmware uploads. The React configurator is available as a firmware build option and runs locally without external web assets. |
| **Remote management** | A self-hosted relay, Fleet Console, and HTTPS API for device status, diagnostics, configuration, and OTA campaigns. Each gateway initiates an outbound secure WebSocket session authenticated with mutual TLS. It can try up to nine configured relay endpoints. Fleet operators authenticate through a configured OIDC provider. |
| **Configuration and updates** | A candidate configuration can be tried before it is confirmed. The gateway restores the previous configuration if the trial expires. Signed OTA updates use two application slots. Fleet can run a pilot rollout and pause a campaign when a device reports a failure. |
| **Telemetry and diagnostics** | The gateway can queue samples from its reference SHT30 polling profile in NVS or on an optional microSD card and send them after connectivity returns. Diagnostics cover serial counters, network and relay status, clock quality, memory, and update progress. |
| **Network options** | Ethernet supports DHCP and static IPv4. An optional USB-LTE build adds PPP and Ethernet/LTE failover. A private management route can use a site router that runs WireGuard. |

The local configurator talks directly to the gateway. In a fleet setup, the same device is managed through its outbound relay connection.

```mermaid
flowchart LR
    Instruments["Meters, sensors, and controllers"] <-->|"RS-232 or RS-485"| Gateway["Ognivo Pulse G1"]
    Application["Metering or SCADA application"] <-->|"Direct TCP or Modbus TCP"| Gateway
    Installer["Installer's browser"] <-->|"Local HTTPS"| Gateway
    Gateway -->|"Outbound mTLS / WSS"| Relay["Self-hosted relay and Fleet API"]
    Operator["Fleet Console and API clients"] <-->|"HTTPS"| Relay
```

## Build and try it

The documented build environment is macOS arm64. See the build guide for the ESP Rust toolchain, Python, ESP-IDF, and Node.js prerequisites. Install the prerequisites before running these commands from the repository root. [Development guide](docs/development.md)

```sh
./tools/setup.sh
cargo +stable install ldproxy --version 0.3.5 --locked
npm --prefix web ci
./tools/build-esp-idf.sh --react-ui
```

- Look for the `ognivo-puls-g1-<version>-esp-idf-react-ui` files under `dist/`, using the value in `VERSION`. The `-usb.bin` image is for initial flashing and `-app.bin` is the application payload for a signed OTA update. Use the SHA-256 manifest and the first-boot guide to verify the image, provision the gateway, and open the local HTTPS UI. [First boot and bench guide](docs/bench.md)
- Build the USB-LTE variant with `./tools/build-esp-idf.sh --usb-lte --react-ui`. It needs a supported USB modem, a powered USB host arrangement, and UART0 access. [USB-LTE setup](docs/bench.md#подключить-usb-lte-модем)
- Build the Fleet Console with `npm --prefix web run build:fleet` after installing the web dependencies. The development guide covers serving it over HTTPS and connecting it to the relay and an identity provider. [Fleet Console setup](docs/development.md#локальный-запуск-fleet-console)

## Validation status

This is a bench-stage prototype. Verification covers Rust tests, browser flows, relay and Fleet integration, ESP32-S3 firmware builds, and offline Secure Boot V2 signature checks. Hardware acceptance still covers serial timing, recovery after power loss, OTA rollback on the board, Ethernet/LTE handover with a live SIM, and sustained operation. [Acceptance checklist](TODO.md)

Run the portable tests without a board.

```sh
cargo test --workspace --locked
cargo test --manifest-path firmware/rust/Cargo.toml --features idf-std --locked
```

## Repository and documentation

| Path | Contents |
| --- | --- |
| [`firmware/`](firmware/) | ESP32-S3 application, board adapters, and build profiles |
| [`crates/gateway-core/`](crates/gateway-core/) and [`crates/gateway-protocol/`](crates/gateway-protocol/) | Shared configuration, serial and protocol logic, and message types |
| [`relay/`](relay/) and [`web/`](web/) | Rust relay and Fleet API, embedded configurator, and Fleet Console |
| [`tools/`](tools/) and [`tests/`](tests/) | Build and provisioning tools, host tests, and bench scenarios |

[Architecture](docs/architecture.md) · [Protocols and wire formats](docs/protocol.md) · [Web management](docs/web-management.md) · [OpenAPI contract](spec/management.openapi.yaml) · [Roadmap](TODO.md)
