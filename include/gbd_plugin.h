/* Plugin ABI for OliverDBG. Plugins are loaded in-process and run with the
   debugger's privileges. Copy this header; do not depend on Rust types.
   A plugin exports: const GbdPlugin *oliver_plugin(void); */

#ifndef GBD_PLUGIN_H
#define GBD_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#define GBD_ABI 1
#define GBD_EVENT_STOP 1
#define GBD_EVENT_EXIT 2

typedef struct GbdHost {
    uint64_t abi;
    void *ctx;
    int (*log)(void *ctx, const char *msg);
    int (*read_mem)(void *ctx, uint64_t addr, void *buf, size_t len);
    int (*write_mem)(void *ctx, uint64_t addr, const void *buf, size_t len);
    int (*get_reg)(void *ctx, const char *name, uint64_t *out);
    int (*set_reg)(void *ctx, const char *name, uint64_t value);
    int (*set_soft_bp)(void *ctx, uint64_t addr);
    int (*remove_bp)(void *ctx, uint64_t addr);
    int (*eval)(void *ctx, const char *expr, uint64_t *out);
    int (*set_comment)(void *ctx, uint64_t addr, const char *text);
    int (*set_label)(void *ctx, uint64_t addr, const char *name);
} GbdHost;

typedef struct GbdPlugin {
    uint64_t abi;
    const char *name;
    const char *provides; /* nullable, space-separated capability ids */
    int (*init)(const GbdHost *host);
    void (*on_event)(const GbdHost *host, int event, uint64_t addr);
    int (*command)(const GbdHost *host, const char *line, char *out, size_t out_len);
    void (*shutdown)(const GbdHost *host);
} GbdPlugin;

#endif
