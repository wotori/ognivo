# Configure the gateway over USB

Use the native USB Serial/JTAG connector on the ESP32-S3 board and a data-capable cable. The setup page runs on the commissioning computer in desktop Chrome or Edge. It reads and writes settings over that USB connection. Ethernet carries instrument traffic and obtains its address via DHCP. Application diagnostics go to UART0. The two instrument UARTs remain available for RS-232 and RS-485.

## First connection

1. Start a local web server from the source checkout.
   ```sh
   python3 -m http.server 8765 --bind 127.0.0.1 --directory web
   ```
2. Open [the setup page](http://127.0.0.1:8765/) and choose **Connect via USB**. Select the Espressif USB Serial/JTAG device. Close any serial monitor that has the port open.
3. Check the board serial, firmware version and Ethernet address. The serial is the hexadecimal factory base MAC. A gateway without a DHCP lease reports that it is awaiting DHCP. Factory settings disable both transports and SHT30 polling.
4. Select a mode and serial format for each port. In raw client mode, enter the destination IPv4 address and TCP port. In server modes, enter the single IPv4 address allowed to connect and the local listening port.
5. For an endpoint that expects a greeting, enter the exact bytes in **Identification bytes**, using two hex digits per byte. For example, the synthetic value `00a7ff` sends three bytes when the raw session starts. **Expected reply** optionally requires an exact byte sequence before UART traffic begins. Use the values agreed with the endpoint operator.
6. Choose **Save to device**. This validates the whole draft and commits one settings record to NVS. Existing sessions continue under the current configuration. **Read active** retrieves the running settings. **Read saved** retrieves the settings for the next boot.
7. Choose **Restart gateway** to apply the saved settings. Reconnect via USB and confirm the active values.

The page supports editing, importing and exporting JSON without a board. Importing a file changes the draft only. Keep exported settings within the installation's access boundary because they may include site addresses and operator-supplied identification bytes. Protect physical access to the native USB connector. The page is served from localhost and needs no Internet access.

## Settings format

The example below uses documentation-only addresses. Replace them with the Ethernet addresses on the instrument network. Ports are ordered as RS-232 and RS-485.

```json
{
  "version": 1,
  "poll_sht30": false,
  "ports": [
    {
      "mode": "raw_client",
      "baud": 9600,
      "parity": "N",
      "stop_bits": 1,
      "peer_ipv4": "192.0.2.20",
      "tcp_port": 4001,
      "modbus_unit": 1,
      "identification_hex": "00a7ff",
      "ack_hex": ""
    },
    {
      "mode": "modbus_server",
      "baud": 19200,
      "parity": "E",
      "stop_bits": 1,
      "peer_ipv4": "192.0.2.21",
      "tcp_port": 1502,
      "modbus_unit": 16,
      "identification_hex": "",
      "ack_hex": ""
    }
  ]
}
```

Each port supports `disabled`, `raw_client` or `raw_server`. RS-485 also supports `modbus_server`. Each interface uses 8 data bits, N/E/O parity, one or two stop bits and one of 1200, 2400, 4800, 9600, 19200, 38400, 57600 or 115200 baud. The permitted Modbus unit ranges from 1 to 247. Raw greetings hold up to 192 bytes and expected replies up to 64. Two incoming profiles require distinct listening ports. To enable the reference SHT30 poller, use RS-485 Modbus server, unit 1, 9600 baud, no parity, one stop bit.

## Physical serial console

A terminal or local integration can use the same USB protocol as the browser. Send UTF-8 text terminated by LF with an eight-hex-digit request ID. The following commands read the board identity and settings.

```text
OGNIVO1 00000001 INFO
OGNIVO1 00000002 GET
OGNIVO1 00000003 SAVED
```

A reply is one line beginning with `OGNIVO1 <same-id> OK ` or `OGNIVO1 <same-id> ERR `. INFO returns board identity, firmware version, current Ethernet IPv4 and the validity of the saved settings. GET and SAVED return JSON. PUT takes the full settings object on the same line, limited to 2047 encoded bytes. Browser import handles formatted files by sending compact JSON. REBOOT activates the saved record. Send one command at a time, discard unrelated lines and match the request ID before accepting the reply.

If settings cannot be loaded at startup, the gateway uses its disabled factory settings. Connect over USB, inspect the status, write a complete valid draft, then restart. Re-read the active configuration to verify recovery. If a PUT times out, read the saved settings before retrying. A factory-wide NVS erase is unnecessary for normal configuration recovery.

## Host checks

Use the pinned ESP-IDF checkout to run the host tests against the same configuration decoder and cJSON source as the firmware.

```sh
IDF_PATH=/path/to/esp-idf python3 tests/test_config.py
```

The Chromium test uses a simulated USB device and covers connection, board identity, validation, saving, getting running and saved values, restart, reconnect and JSON import/export. Install Python Playwright and Chromium to run it.

```sh
python3 tests/setup_ui_check.py
```

Set `CHROME_BIN` to an existing Chrome or Chromium executable to select a local browser.
