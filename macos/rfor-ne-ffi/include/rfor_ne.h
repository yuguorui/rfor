#ifndef RFOR_NE_H
#define RFOR_NE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const uint8_t *data;
    size_t len;
    const char *remote_ip;
    uint16_t remote_port;
} rfor_ne_udp_datagram;

typedef void (*rfor_ne_tcp_write_cb)(void *ctx, const uint8_t *data, size_t len);
typedef void (*rfor_ne_tcp_read_cb)(void *ctx);
typedef void (*rfor_ne_tcp_close_cb)(void *ctx, int32_t err_code);
typedef void (*rfor_ne_udp_recv_cb)(
    void *ctx,
    const rfor_ne_udp_datagram *datagrams,
    size_t count
);
typedef void (*rfor_ne_udp_close_cb)(void *ctx, int32_t err_code);

void rfor_ne_set_geo_dirs(const char *dirs_newline_sep_utf8);

int32_t rfor_ne_start(
    const char *yaml_utf8,
    const char *log_path_utf8,
    char *err_buf,
    size_t err_buf_len
);

int32_t rfor_ne_reload_yaml(
    const char *yaml_utf8,
    char *err_buf,
    size_t err_buf_len
);

void rfor_ne_clear_traffic(void);
char *rfor_ne_traffic_json(void);
char *rfor_ne_logs_tail(void);
void rfor_ne_clear_logs(void);
void rfor_ne_clear_logs_at(const char *log_path_utf8);
void rfor_ne_log_error(const char *log_path_utf8, const char *msg_utf8);
void rfor_ne_free_string(char *ptr);
void rfor_ne_stop(void);

bool rfor_ne_should_intercept_tcp(
    const char *dst_ip,
    uint16_t dst_port,
    const char *signing_id,
    const char *exe_path
);
bool rfor_ne_should_intercept_udp_flow(
    const char *signing_id,
    const char *exe_path
);
bool rfor_ne_udp_enabled(void);

char *rfor_ne_excluded_cidrs_alloc(void);

uint64_t rfor_ne_tcp_open(
    const char *src_ip,
    uint16_t src_port,
    const char *dst_ip,
    uint16_t dst_port,
    const char *remote_hostname,
    const char *signing_id,
    const char *exe_path,
    void *ctx,
    rfor_ne_tcp_write_cb write_cb,
    rfor_ne_tcp_read_cb read_cb,
    rfor_ne_tcp_close_cb close_cb
);

/* Deliver a chunk read in response to read_cb. Returns 0 = ok, -1 = closed/error. */
int32_t rfor_ne_tcp_push(uint64_t handle, const uint8_t *data, size_t len);
/* Signal completion of the single in-flight NEAppProxyTCPFlow.write call. */
void rfor_ne_tcp_write_done(uint64_t handle);
void rfor_ne_tcp_close(uint64_t handle, bool abort);

uint64_t rfor_ne_udp_open(
    const char *src_ip,
    uint16_t src_port,
    const char *signing_id,
    const char *exe_path,
    void *ctx,
    rfor_ne_udp_recv_cb recv_cb,
    rfor_ne_udp_close_cb close_cb
);

int32_t rfor_ne_udp_send(
    uint64_t handle,
    const char *dst_ip,
    uint16_t dst_port,
    const uint8_t *data,
    size_t len
);

/* Signal completion of the in-flight NEAppProxyUDPFlow.writeDatagrams batch. */
void rfor_ne_udp_write_done(uint64_t handle);

void rfor_ne_udp_close(uint64_t handle);

#ifdef __cplusplus
}
#endif

#endif /* RFOR_NE_H */
