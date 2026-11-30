# Сборка и стенд

Сборка на macOS arm64 требует Git, CMake, Python 3.12, rustup и espup 0.19.0. Linux поддерживают те же инструменты, проверка на Linux открыта. Если установлено несколько Python, поставьте нужный первым в PATH. На macOS с Homebrew команда `export PATH="/opt/homebrew/opt/python@3.12/libexec/bin:$PATH"` выбирает версию 3.12.

```sh
./tools/setup.sh
cargo test --workspace --locked
./tools/build.sh
```

Скрипт собирает Rust для Xtensa, линкует его с ESP-IDF 5.4.5, проверяет размер образа и формирует в `dist/` полный USB-образ, файл приложения и SHA-256. Два слота OTA по 4 МиБ используют одну таблицу разделов с первого запуска.

На ревизии ESP32-S3-ETH-M без камеры подключите RS-232 через MAX3232 (GPIO1 TX, GPIO2 RX), RS-485 через MAX3485 (GPIO15 TX, GPIO16 RX, GPIO17 RTS). Проверьте полярность управления DE и /RE. Удерживайте DE в приёме внешней подтяжкой при сбросе. Входы ESP32 рассчитаны на 3,3 В. Для начала подключите по USB-C только плату и Ethernet с DHCP, затем подключайте трансиверы.

Прошивка отдельно собранного нового макета выполняется из корня. Укажите фактическое имя USB-порта платы. Эта команда записывает загрузчик, таблицу разделов, начальные данные OTA и приложение.

```sh
export IDF_PATH="$PWD/.local/esp-idf" IDF_TOOLS_PATH="$PWD/.local/idf-tools"
. "$IDF_PATH/export.sh"
(cd dist && shasum -a 256 -c ognivo-puls-g1-0.1.0.sha256)
python -m esptool --chip esp32s3 --port "$PORT" write_flash 0x0 dist/ognivo-puls-g1-0.1.0-usb.bin
idf.py -C firmware -B "$PWD/build" -p "$PORT" monitor
```

После загрузки проверьте журнал USB и строку `ethernet: DHCP`. Полный USB-образ предназначен для начального программирования. При повторной записи он перезаписывает NVS между таблицей разделов и первым приложением. Файл `-app.bin` — только приложение.
