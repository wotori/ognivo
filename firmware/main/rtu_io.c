#include "gateway_config.h"
#include "ports.h"

/* Upper bound on RTU end-of-frame silence, rounded up to the 1-ms RTOS tick. */
static unsigned frame_gap(int port)
{
    const gateway_port_config_t *cfg = &gateway_config_active()->ports[port - 1];
    unsigned bits = 1 + 8 + (cfg->parity != 'N') + cfg->stop_bits;
    return cfg->baud > 19200 ? 2 : (3500 * bits + cfg->baud - 1) / cfg->baud;
}

void bus_rtu_recover(int port)
{
    port_delay_ms(500);
    port_discard_input(port);
}

/* Called with the RS-485 port lease held by the requesting session. */
int bus_rtu(int port, const uint8_t *tx, size_t len, uint8_t *reply, size_t cap)
{
    unsigned gap = frame_gap(port);
    port_discard_input(port);
    port_delay_ms(gap + 1);
    if (port_write(port, tx, len) < 0) {
        bus_rtu_recover(port);
        return -1;
    }
    int n = port_read(port, reply, 1, 500);
    if (n != 1) {
        port_frame_error(port, true);
        bus_rtu_recover(port);
        return -1;
    }
    /* One bounded ADU. A 257th byte invalidates the whole response. */
    for (;;) {
        uint8_t extra;
        bool full = (size_t)n == cap;
        int got = port_read(port, full ? &extra : reply + n, 1, gap + 1);
        if (got == 0) return n;
        if (full || got < 0) {
            port_frame_error(port, false);
            bus_rtu_recover(port);
            return -1;
        }
        n += got;
    }
}
