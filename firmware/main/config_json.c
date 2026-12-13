#include "config_json.h"

#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#ifdef ESP_PLATFORM
#include "lwip/sockets.h"
#else
#include <arpa/inet.h>
#endif

static const char *const mode_names[] = {"disabled", "raw_server", "raw_client", "modbus_server"};
static const uint32_t baud_rates[] = {1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200};

void config_defaults(gateway_config_t *config)
{
    memset(config, 0, sizeof(*config));
    for (int i = 0; i < 2; i++) {
        gateway_port_config_t *p = &config->ports[i];
        p->baud = 9600;
        p->parity = 'N';
        p->stop_bits = 1;
        p->tcp_port = i == 0 ? 4001 : 1502;
        p->modbus_unit = 1;
    }
}

static bool fields(const cJSON *object, const char *const *names, size_t count)
{
    if (!cJSON_IsObject(object)) return false;
    unsigned seen = 0;
    for (const cJSON *item = object->child; item; item = item->next) {
        size_t index = 0;
        while (index < count && strcmp(item->string, names[index])) index++;
        if (index == count || (seen & (1u << index))) return false;
        seen |= 1u << index;
    }
    return seen == (1u << count) - 1u;
}

static const char *string(const cJSON *obj, const char *key)
{
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(obj, key));
}

static int integer(const cJSON *obj, const char *key, int low, int high)
{
    const cJSON *n = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!cJSON_IsNumber(n) || !(n->valuedouble >= low && n->valuedouble <= high) ||
            n->valuedouble != (double)n->valueint) return -1;
    return n->valueint;
}

static int nibble(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

static bool decode(const char *hex, uint8_t *bytes, size_t capacity, uint16_t *length)
{
    if (!hex) return false;
    size_t n = strlen(hex);
    if ((n & 1) || n / 2 > capacity) return false;
    for (size_t i = 0; i < n; i += 2) {
        int a = nibble(hex[i]), b = nibble(hex[i + 1]);
        if (a < 0 || b < 0) return false;
        bytes[i / 2] = (uint8_t)((a << 4) | b);
    }
    *length = n / 2;
    return true;
}

static const char *parse_port(const cJSON *obj, int index, gateway_port_config_t *p)
{
    static const char *const names[] = {"mode", "baud", "parity", "stop_bits", "peer_ipv4",
        "tcp_port", "modbus_unit", "identification_hex", "ack_hex"};
    if (!fields(obj, names, sizeof(names) / sizeof(names[0]))) return "invalid or missing port fields";
    const char *mode = string(obj, "mode");
    for (p->mode = 0; p->mode < sizeof(mode_names) / sizeof(mode_names[0]); p->mode++)
        if (mode && !strcmp(mode, mode_names[p->mode])) break;
    if (p->mode > GATEWAY_MODBUS_SERVER || (index == 0 && p->mode == GATEWAY_MODBUS_SERVER))
        return "invalid mode for port";
    int baud = integer(obj, "baud", 1200, 115200);
    for (size_t i = 0; i < sizeof(baud_rates) / sizeof(baud_rates[0]); i++)
        if (baud == (int)baud_rates[i]) p->baud = baud_rates[i];
    if (!p->baud) return "unsupported baud rate";
    const char *parity = string(obj, "parity");
    int stop = integer(obj, "stop_bits", 1, 2);
    if (!parity || strlen(parity) != 1 || !strchr("NEO", *parity) || stop < 0)
        return "invalid parity or stop bits";
    p->parity = *parity;
    p->stop_bits = stop;
    const char *peer = string(obj, "peer_ipv4");
    if (!peer || strlen(peer) >= sizeof(p->peer_ipv4)) return "invalid peer IPv4 address";
    if (*peer || p->mode != GATEWAY_DISABLED) {
        struct in_addr address;
        char canonical[16];
        if (inet_pton(AF_INET, peer, &address) != 1 ||
                !inet_ntop(AF_INET, &address, canonical, sizeof(canonical)) || strcmp(canonical, peer))
            return "peer must be a dotted-decimal IPv4 address";
        unsigned first = ntohl(address.s_addr) >> 24;
        if (first == 0 || first >= 224) return "peer must be a unicast IPv4 address";
    }
    strcpy(p->peer_ipv4, peer);
    int tcp = integer(obj, "tcp_port", 1, 65535);
    int unit = integer(obj, "modbus_unit", 1, 247);
    if (tcp < 0 || unit < 0) return "invalid TCP port or Modbus unit";
    p->tcp_port = tcp;
    p->modbus_unit = unit;
    if (!decode(string(obj, "identification_hex"), p->greeting, sizeof(p->greeting), &p->greeting_len)
            || !decode(string(obj, "ack_hex"), p->ack, sizeof(p->ack), &p->ack_len))
        return "invalid greeting or acknowledgement hex";
    if (p->ack_len && !p->greeting_len) return "acknowledgement needs a greeting";
    if (p->mode == GATEWAY_MODBUS_SERVER && p->greeting_len) return "Modbus TCP must start with MBAP";
    return NULL;
}

static bool server(const gateway_port_config_t *p)
{
    return p->mode == GATEWAY_MODBUS_SERVER || p->mode == GATEWAY_RAW_SERVER;
}

const char *config_parse(const char *json, gateway_config_t *out)
{
    static const char *const names[] = {"version", "ports", "poll_sht30"};
    if (!json || strlen(json) >= GATEWAY_JSON_SIZE || strstr(json, "\\u0000"))
        return "invalid configuration length or encoding";
    /* The only containers in a valid record are the root object, the ports
       array and two port objects. No string field admits container delimiters. */
    unsigned containers = 0;
    for (const char *s = json; *s; s++) {
        if ((*s == '{' || *s == '[') && ++containers > 4)
            return "invalid configuration nesting";
    }
    cJSON *root = cJSON_ParseWithLengthOpts(json, strlen(json) + 1, NULL, true);
    if (!root) return "invalid JSON";
    gateway_config_t next = {0};
    const cJSON *ports = cJSON_GetObjectItemCaseSensitive(root, "ports");
    const cJSON *poll = cJSON_GetObjectItemCaseSensitive(root, "poll_sht30");
    const char *error = "expected version 1, two ports and a polling flag";
    if (fields(root, names, sizeof(names) / sizeof(names[0])) && integer(root, "version", 1, 1) == 1 &&
            cJSON_IsArray(ports) && cJSON_GetArraySize(ports) == 2 && cJSON_IsBool(poll)) {
        next.poll_sht30 = cJSON_IsTrue(poll);
        error = parse_port(cJSON_GetArrayItem(ports, 0), 0, &next.ports[0]);
        if (!error) error = parse_port(cJSON_GetArrayItem(ports, 1), 1, &next.ports[1]);
        if (!error && server(&next.ports[0]) && server(&next.ports[1]) &&
                next.ports[0].tcp_port == next.ports[1].tcp_port)
            error = "server ports must listen on different TCP ports";
        if (!error && next.poll_sht30 && (next.ports[1].mode != GATEWAY_MODBUS_SERVER ||
                next.ports[1].modbus_unit != 1 || next.ports[1].baud != 9600 ||
                next.ports[1].parity != 'N' || next.ports[1].stop_bits != 1))
            error = "SHT30 needs RS-485 Modbus unit 1, 9600 8N1";
    }
    cJSON_Delete(root);
    if (!error) *out = next;
    return error;
}

static void encode(const uint8_t *bytes, size_t length, char *hex)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < length; i++) {
        *hex++ = digits[bytes[i] >> 4];
        *hex++ = digits[bytes[i] & 15];
    }
    *hex = '\0';
}

bool config_format(const gateway_config_t *config, char *out, size_t capacity)
{
    int n = snprintf(out, capacity, "{\"version\":1,\"poll_sht30\":%s,\"ports\":[",
                     config->poll_sht30 ? "true" : "false");
    if (n < 0 || (size_t)n >= capacity) return false;
    for (int i = 0; i < 2; i++) {
        const gateway_port_config_t *p = &config->ports[i];
        char greeting[sizeof(p->greeting) * 2 + 1], ack[sizeof(p->ack) * 2 + 1];
        encode(p->greeting, p->greeting_len, greeting);
        encode(p->ack, p->ack_len, ack);
        out += n;
        capacity -= n;
        n = snprintf(out, capacity, "%s{\"mode\":\"%s\",\"baud\":%lu,\"parity\":\"%c\","
            "\"stop_bits\":%u,\"peer_ipv4\":\"%s\",\"tcp_port\":%u,\"modbus_unit\":%u,"
            "\"identification_hex\":\"%s\",\"ack_hex\":\"%s\"}", i ? "," : "", mode_names[p->mode],
            (unsigned long)p->baud, p->parity, p->stop_bits, p->peer_ipv4, p->tcp_port, p->modbus_unit, greeting, ack);
        if (n < 0 || (size_t)n >= capacity) return false;
    }
    if ((size_t)n + 3 > capacity) return false;
    memcpy(out + n, "]}", 3);
    return true;
}
