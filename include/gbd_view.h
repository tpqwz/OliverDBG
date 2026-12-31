/* View ABI for OliverDBG. The host owns the window and the debug session.
   A view is an in-process shared library, loaded with the debugger's
   privileges. It is not sandboxed. The host copies this vtable and calls
   it each frame. Saving the view's source rebuilds the library; the host
   loads the new one and keeps the same process and the same debuggee.
   Do not store the GbdViewApi pointer, or any function pointer from it.
   Those addresses die at the next reload.

   The view exports: const GbdView *oliver_view(void);
   A view whose abi is not GBD_VIEW_ABI is not called.

   Button and selectable text may end with "##" and an id salt. The salt
   is not drawn. Use it when the same label appears on more than one row.
   A disassembly row uses the salt "dmenu-" plus the address. The host
   opens the disassembly menu on a right-click of that row.

   query and command return malloc'd strings. Free them with free_str.
   text_get writes into the caller buffer. Text ids and nums live in the
   host, so they survive a reload.

   query:
     status -> {"text","output","view","running","rip","listed"}
     results -> {"kind","text","rows":[{"addr","text"}]}
     disasm <hex> <count> -> [{addr,bytes,text,comment,label,branch,mem,next,is_bp,is_ip}]
     follow <hex> -> {"target"}
     insnprev <hex> -> {"addr"}
     regs -> [{name,text,value,changed}]
     mem <hex> <len> -> {"base","bytes"}
     stack -> [{addr,value,symbol}]
     stackdecode -> {"text"}
     log, trace -> [string]
     bps -> [{addr,kind,enabled,condition}]
     modules -> [{base,name}]
     maps -> [{start,end,perms,path}]
     threads -> [{tid,running,current}]
     hits -> {"hits":[{addr,value}],"width"}
     watches -> [{expr,value}]
     patches -> [{addr,current}]
     callstack -> [{addr,via,symbol}]
     caps -> [{name,state}]
   An error is {"error":"..."}.

   text ids: path, pid, cmd, disasm, disasm_nav, hex_at, hex_write, scan_type,
   scan_mode, scan_value, scan_hi, watch, reg_name, reg_value, goto.
   nums: follow (missing means 1), has_sel, sel, disasm_n (missing means 96).
*/

#ifndef GBD_VIEW_H
#define GBD_VIEW_H

#include <stddef.h>
#include <stdint.h>

#define GBD_VIEW_ABI 1

typedef struct GbdViewApi GbdViewApi;

typedef struct GbdViewApi {
    uint64_t abi;
    void *user;
    void (*label)(void *user, const char *text, uint32_t rgb);
    int (*button)(void *user, const char *text);
    int (*selectable)(void *user, const char *text, int selected, uint32_t rgb);
    int (*text_edit)(void *user, const char *id, const char *hint, float width);
    void (*separator)(void *user);
    void (*horizontal)(void *user, void (*body)(const GbdViewApi *api));
    void (*scroll)(void *user, const char *id, int stick_bottom, float max_h, void (*body)(const GbdViewApi *api));
    char *(*query)(void *user, const char *what);
    char *(*command)(void *user, const char *line);
    void (*free_str)(char *s);
    int (*text_get)(void *user, const char *id, char *buf, size_t cap);
    void (*text_set)(void *user, const char *id, const char *value);
    uint64_t (*get_num)(void *user, const char *key);
    void (*set_num)(void *user, const char *key, uint64_t value);
    int (*key_pressed)(void *user, const char *name);
} GbdViewApi;

typedef struct GbdView {
    uint64_t abi;
    void (*toolbar)(const GbdViewApi *api);
    void (*tab)(const GbdViewApi *api, const char *name);
    void (*keys)(const GbdViewApi *api);
    void (*bottom)(const GbdViewApi *api);
} GbdView;

#endif
