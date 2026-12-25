#include "interfaces/uart_hal.h"

#include <stdbool.h>
#include <stdint.h>

#include "interfaces/hal_io.h"
#include "kernel/config.h"

#define COM1_BASE 0x3F8u

#define COM_REG_DATA       0u
#define COM_REG_INTERRUPT  1u
#define COM_REG_FIFO       2u    
#define COM_REG_LINE       3u
#define COM_REG_MODEM      4u
#define COM_REG_STATUS     5u
#define COM_REG_SCRATCH    7u

#define COM_LINE_DLAB      0x80u
#define COM_STATUS_TX_EMPTY 0x20u
#define COM_IIR_FIFO_MASK   0xC0u

 








#define COM_TX_POLL_LIMIT   20000u

 




#define COM_TX_FIFO_DEPTH   16u

 









static uint8_t g_uart_state = 0u;
static uint8_t g_uart_burst = 1u;

static void x86_uart_write_reg(uint16_t reg, uint8_t value)
{
    hal_io_out8((uint16_t)(COM1_BASE + reg), value);
}

static uint8_t x86_uart_read_reg(uint16_t reg)
{
    return hal_io_in8((uint16_t)(COM1_BASE + reg));
}

 









static uint8_t x86_uart_probe(void)
{
#if defined(OS_CONFIG_SERIAL_ASSUME_PRESENT) && OS_CONFIG_SERIAL_ASSUME_PRESENT
    return 1u;
#else
    uint8_t saved = x86_uart_read_reg(COM_REG_SCRATCH);
    x86_uart_write_reg(COM_REG_SCRATCH, 0x5Au);
    bool ok = (x86_uart_read_reg(COM_REG_SCRATCH) == 0x5Au);
    if (ok) {
        x86_uart_write_reg(COM_REG_SCRATCH, 0xA5u);
        ok = (x86_uart_read_reg(COM_REG_SCRATCH) == 0xA5u);
    }
    x86_uart_write_reg(COM_REG_SCRATCH, saved);
    return ok ? 1u : 2u;
#endif
}

static void x86_uart_init(uint32_t baud)
{
    uint16_t divisor = 1u;
    if (baud != 0u) {
        uint32_t raw_divisor = 115200u / baud;
        if (raw_divisor == 0u) {
            raw_divisor = 1u;
        }
        divisor = (uint16_t)raw_divisor;
    }

    x86_uart_write_reg(COM_REG_INTERRUPT, 0x00);
    x86_uart_write_reg(COM_REG_LINE, COM_LINE_DLAB);
    x86_uart_write_reg(COM_REG_DATA, (uint8_t)(divisor & 0xFFu));
    x86_uart_write_reg(COM_REG_INTERRUPT, (uint8_t)((divisor >> 8) & 0xFFu));
    x86_uart_write_reg(COM_REG_LINE, 0x03);
    x86_uart_write_reg(COM_REG_FIFO, 0xC7);
    x86_uart_write_reg(COM_REG_MODEM, 0x0B);

     
    g_uart_burst =
        ((x86_uart_read_reg(COM_REG_FIFO) & COM_IIR_FIFO_MASK) == COM_IIR_FIFO_MASK)
            ? (uint8_t)COM_TX_FIFO_DEPTH : 1u;

    g_uart_state = x86_uart_probe();
}

 

static bool x86_uart_wait_tx(void)
{
    for (uint32_t t = COM_TX_POLL_LIMIT; t != 0u; --t) {
        if ((x86_uart_read_reg(COM_REG_STATUS) & COM_STATUS_TX_EMPTY) != 0u) {
            return true;
        }
    }
    return false;
}

static void x86_uart_write_char(char c)
{
    if (g_uart_state == 2u) {
        return;
    }
    if (!x86_uart_wait_tx()) {
        return;
    }
    x86_uart_write_reg(COM_REG_DATA, (uint8_t)c);
}

static void x86_uart_write_string(const char *s)
{
    if (!s || g_uart_state == 2u) {
        return;
    }

    uint32_t room = 0u;
    while (*s) {
        char c = *s++;
         
        if (room == 0u) {
            if (!x86_uart_wait_tx()) {
                return;
            }
            room = g_uart_burst;
        }
        if (c == '\n') {
            x86_uart_write_reg(COM_REG_DATA, (uint8_t)'\r');
            if (--room == 0u) {
                if (!x86_uart_wait_tx()) {
                    return;
                }
                room = g_uart_burst;
            }
        }
        x86_uart_write_reg(COM_REG_DATA, (uint8_t)c);
        --room;
    }
}

static int x86_uart_read_char(void)
{
    return -1;
}

static const uart_hal_t g_x86_uart_hal = {
    .init = x86_uart_init,
    .write_char = x86_uart_write_char,
    .write_string = x86_uart_write_string,
    .read_char = x86_uart_read_char,
};

const uart_hal_t *uart_hal_get(void)
{
    return &g_x86_uart_hal;
}
