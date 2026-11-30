#include "channels.h"

#include <stdlib.h>
#include <string.h>
#include "identity.h"
#include "mbedtls/base64.h"
#include "ports.h"
#include "settings.h"

extern int ognivo_channel_find(ognivo_channels_t *, const char *id);
extern bool ognivo_channel_open(ognivo_channels_t *, int port, const char *id, bool raw, uint32_t ttl_ms);
extern void ognivo_channel_close(ognivo_channels_t *, int port);
extern size_t ognivo_channel_raw_capacity(ognivo_channels_t *, int port);
extern int ognivo_channel_incoming(ognivo_channels_t *, int port, bool raw, uint64_t seq, size_t size);
extern bool ognivo_channel_outgoing(ognivo_channels_t *, int port, char id[36], uint64_t *seq);
extern bool ognivo_allowed_read(const uint8_t *, size_t);

static const char *field(const cJSON *object, const char *key)
{
    const char *value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, key));
    return value ? value : "";
}

static cJSON *error(const char **type, const char *reason)
{
    *type = "error";
    cJSON *result = cJSON_CreateObject();
    cJSON_AddStringToObject(result, "code", reason);
    return result;
}

static cJSON *reply(const char **type, const char *message, const char *id, const char *status)
{
    *type = message;
    cJSON *result = cJSON_CreateObject();
    cJSON_AddStringToObject(result, "channel_id", id);
    if (status) cJSON_AddStringToObject(result, "status", status);
    return result;
}

static const char *incoming_error(ognivo_channels_t *channels, int port, const cJSON *body, bool raw, size_t size)
{
    const double seq = cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(body, "seq"));
    const uint64_t sequence = seq >= 0 && seq <= UINT32_MAX && seq == (uint32_t)seq
        ? (uint32_t)seq : UINT64_MAX;
    switch (ognivo_channel_incoming(channels, port, raw, sequence, size)) {
        case 0: return NULL;
        case 2: return "sequence";
        case 3: return "invalid_data";
        default: return "channel_unavailable";
    }
}

static size_t decode(const cJSON *body, uint8_t *data, size_t capacity)
{
    const char *encoded = field(body, "data_b64");
    size_t len = strlen(encoded), decoded = 0;
    if (len > 4 * ((capacity + 2) / 3)) return 0;
    if (mbedtls_base64_decode(data, capacity, &decoded, (const unsigned char *)encoded, len)) return 0;
    return decoded;
}

static cJSON *send_raw(ognivo_channels_t *channels, int port, const char *id, const cJSON *body, const char **type)
{
    const size_t capacity = ognivo_channel_raw_capacity(channels, port);
    if (!capacity) return error(type, "channel_unavailable");
    uint8_t *data = malloc(capacity);
    if (!data) return error(type, "busy");
    const size_t size = decode(body, data, capacity);
    const char *reason = incoming_error(channels, port, body, true, size);
    if (!reason && port_write(port, data, size) != (int)size) {
        ognivo_channel_close(channels, port);
        reason = "unknown_outcome";
    }
    free(data);
    return reason ? error(type, reason) : reply(type, "serial.result", id, "ok");
}

static cJSON *exchange(ognivo_channels_t *channels, int port, const char *id, const cJSON *body, const char **type)
{
    uint8_t request[256], response[256], encoded[345];
    const char *profile = field(body, "profile_id");
    const size_t size = decode(body, request, sizeof(request));
    const char *reason = incoming_error(channels, port, body, false, size);
    if (reason) return error(type, reason);

    int count = -1;
    if (port == 2 && !strcmp(profile, "modbus.read") && ognivo_allowed_read(request, size)) {
        count = bus_rtu(port, request, size, response, sizeof(response));
    } else if (port == 1 && !strcmp(profile, "rs232.idle")) {
        if (port_write(port, request, size) == (int)size) {
            count = port_read(port, response, 1, ognivo_port_first_byte_ms());
            while (count > 0 && count < sizeof(response)) {
                int read_count = port_read(port, response + count, 1, ognivo_port_exchange_gap());
                if (read_count <= 0) break;
                count += read_count;
            }
        }
    } else {
        return error(type, "profile_denied");
    }

    size_t encoded_size;
    if (count <= 0 || mbedtls_base64_encode(encoded, sizeof(encoded), &encoded_size, response, count)) {
        return reply(type, "serial.result", id, "unknown_outcome");
    }
    cJSON *result = reply(type, "serial.result", id, "ok");
    cJSON_AddStringToObject(result, "data_b64", (char *)encoded);
    return result;
}

cJSON *channel_command(ognivo_channels_t *channels, const cJSON *msg, const char **type)
{
    const cJSON *body = cJSON_GetObjectItemCaseSensitive(msg, "body");
    const char *id = field(body, "channel_id");
    const char *command = field(msg, "type");
    if (!valid_uuid(id)) return error(type, "invalid_channel");

    if (!strcmp(command, "serial.open")) {
        const char *port_name = field(body, "port_id");
        int port = !strcmp(port_name, "rs232") ? 1 : !strcmp(port_name, "rs485") ? 2 : 0;
        const char *mode = field(body, "mode");
        const bool raw = !strcmp(mode, "raw");
        const double ttl = cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(body, "lease_ms"));
        if (!port || (!raw && strcmp(mode, "exchange")) || !(ttl >= 100 && ttl <= 60000) || ttl != (uint32_t)ttl) {
            return error(type, "invalid_channel");
        }
        if (!ognivo_channel_open(channels, port, id, raw, (uint32_t)ttl)) return error(type, "busy");
        // Проверка режима выполняется с тем же захватом UART, что и применение настроек.
        uint8_t configured = settings_current().uart[port - 1].enabled;
        if (configured != (raw || port == 1 ? 1 : 2)) {
            ognivo_channel_close(channels, port);
            return error(type, "channel_unavailable");
        }
        if (port_flush_input(port)!=0) {
            ognivo_channel_close(channels,port);
            return error(type,"channel_unavailable");
        }
        return reply(type, "serial.opened", id, NULL);
    }

    int port = ognivo_channel_find(channels, id);
    if (!port) return error(type, "expired");
    if (!strcmp(command, "serial.close")) {
        ognivo_channel_close(channels, port);
        return reply(type, "serial.closed", id, NULL);
    }
    if (!strcmp(command, "serial.data")) return send_raw(channels, port, id, body, type);
    if (!strcmp(command, "serial.exchange")) return exchange(channels, port, id, body, type);
    return error(type, "unsupported");
}

cJSON *channel_sample(ognivo_channels_t *channels, int port)
{
    size_t capacity = ognivo_channel_raw_capacity(channels, port);
    if (!capacity) return NULL;
    uint8_t data[512], encoded[685];
    int count = port_read(port, data, capacity < sizeof(data) ? capacity : sizeof(data), 0);
    size_t encoded_size;
    if (count <= 0 || mbedtls_base64_encode(encoded, sizeof(encoded), &encoded_size, data, count)) return NULL;

    char id[37] = {0};
    uint64_t seq;
    if (!ognivo_channel_outgoing(channels, port, id, &seq)) return NULL;
    cJSON *result = cJSON_CreateObject();
    cJSON_AddStringToObject(result, "channel_id", id);
    cJSON_AddNumberToObject(result, "seq", seq);
    cJSON_AddStringToObject(result, "data_b64", (char *)encoded);
    return result;
}
