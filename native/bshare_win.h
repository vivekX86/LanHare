#ifndef BSHARE_WIN_H
#define BSHARE_WIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Network & adapter enumeration
int32_t  bsw_net_init(void);
int32_t  bsw_get_adapters_json(uint8_t *out, size_t out_len);
int32_t  bsw_get_computer_name(uint8_t *out, size_t out_len);
int32_t  bsw_get_self_path(uint8_t *out, size_t out_len);
int32_t  bsw_get_user_data_dir(uint8_t *out, size_t out_len);

uint64_t bsw_tcp_listen(uint16_t port, int32_t loopback_only);
uint64_t bsw_tcp_accept(uint64_t listen_fd, uint8_t *peer_ip_out, size_t peer_ip_cap, uint32_t *peer_ip_len, size_t peer_ip_len_cap);
int32_t  bsw_tcp_peer_ip(uint64_t fd, uint8_t *out, size_t out_len);
uint64_t bsw_tcp_connect(const uint8_t *ip, size_t ip_len, uint16_t port, int32_t timeout_ms);
int32_t  bsw_tcp_tune(uint64_t fd, int32_t nodelay, int32_t buf_bytes);
int32_t  bsw_tcp_send(uint64_t fd, const uint8_t *data, size_t len);
int32_t  bsw_tcp_recv(uint64_t fd, uint8_t *buf, size_t len, int32_t timeout_ms);
int32_t  bsw_tcp_recv_exact(uint64_t fd, uint8_t *buf, size_t len, int32_t timeout_ms);
int32_t  bsw_tcp_shutdown(uint64_t fd);
int32_t  bsw_tcp_close(uint64_t fd);
int32_t  bsw_local_port_listening(uint16_t port);

// Fast buffer copy & coalesced iSCSI PDU send
void     bsw_copy_bytes(uint8_t *dst, size_t dst_len, size_t dst_off, const uint8_t *src, size_t src_len, size_t src_off, size_t count);
int32_t  bsw_send_iscsi_pdu(uint64_t fd, const uint8_t *bhs, size_t bhs_len, const uint8_t *data, size_t data_len);
int32_t  bsw_send_iscsi_data_in_and_good(uint64_t fd, uint32_t itt, uint32_t edtl, uint32_t stat_sn, uint32_t exp_cmd_sn, uint32_t max_cmd_sn, uint32_t max_seg, const uint8_t *data, size_t data_len);

// Pipelined NBD client with 128 MB LRU cache & adaptive sequential prefetch
uint64_t bsw_nbd_client_create(const uint8_t *host_ip, size_t ip_len, uint16_t port, uint64_t stop_ev, uint64_t cached_disk_bytes);
int32_t  bsw_nbd_client_ensure_connected(uint64_t client, uint64_t *disk_bytes_out, size_t disk_bytes_len);
int32_t  bsw_nbd_client_read(uint64_t client, uint64_t start_lba, uint32_t count, uint8_t *out, size_t out_len);
int32_t  bsw_nbd_client_stats(uint64_t client, uint64_t *stats_out, size_t stats_len);
void     bsw_nbd_client_reset_cache(uint64_t client);
void     bsw_nbd_client_close(uint64_t client);

uint64_t bsw_udp_open_broadcast(uint16_t bind_port);
int32_t  bsw_udp_send_to(uint64_t fd, const uint8_t *ip, size_t ip_len, uint16_t port, const uint8_t *data, size_t len);
int32_t  bsw_udp_recv_from(uint64_t fd, uint8_t *buf, size_t len, uint8_t *sender_ip_out, size_t sender_ip_cap, uint32_t *sender_ip_len, size_t sender_ip_len_cap, int32_t timeout_ms);

// WinHTTP
int32_t  bsw_https_req(const uint8_t *host, size_t host_len,
                       const uint8_t *method, size_t method_len,
                       const uint8_t *path, size_t path_len,
                       const uint8_t *body, size_t body_len,
                       uint32_t *status_out, size_t status_len,
                       uint8_t *resp_out, size_t resp_cap);
int32_t  bsw_https_get_bytes(const uint8_t *host, size_t host_len,
                             const uint8_t *path, size_t path_len,
                             uint32_t *status_out, size_t status_len,
                             uint8_t *resp_out, size_t resp_cap);
uint64_t bsw_http_head_size(const uint8_t *url, size_t url_len);
int32_t  bsw_http_read_range(const uint8_t *url, size_t url_len, uint64_t offset, uint8_t *buf, size_t len);

// Drives, filesystem, virtual volumes, junctions
uint32_t bsw_get_logical_drives_mask(void);
int32_t  bsw_get_system_drives_json(uint8_t *out, size_t out_len);
int32_t  bsw_query_dos_device(const uint8_t *letter, size_t letter_len, uint8_t *out, size_t out_len);
int32_t  bsw_map_subst_drive(const uint8_t *letter, size_t letter_len, const uint8_t *folder, size_t folder_len);
int32_t  bsw_unmap_subst_drive(const uint8_t *letter, size_t letter_len);
int32_t  bsw_create_junction(const uint8_t *link_path, size_t link_len, const uint8_t *target_path, size_t target_len);
int32_t  bsw_remove_junction(const uint8_t *link_path, size_t link_len);
int32_t  bsw_list_dir_json(const uint8_t *dir_path, size_t dir_len, uint8_t *out, size_t out_len);
int32_t  bsw_is_dir(const uint8_t *path, size_t len);
int32_t  bsw_is_file(const uint8_t *path, size_t len);
int32_t  bsw_is_reparse(const uint8_t *path, size_t len);
int32_t  bsw_mkdir_all(const uint8_t *path, size_t len);
int32_t  bsw_delete_file(const uint8_t *path, size_t len);
int32_t  bsw_set_hidden(const uint8_t *path, size_t len);

uint64_t bsw_open_raw_vhd_volume(const uint8_t *drive_letter, size_t letter_len, int32_t allow_physical, uint64_t *size_out, size_t size_len, int32_t *err_out, size_t err_len);
uint64_t bsw_open_file_rw(const uint8_t *path, size_t path_len, int32_t create_mode);
uint64_t bsw_open_file_ro(const uint8_t *path, size_t path_len);
int32_t  bsw_read_path_at(const uint8_t *path, size_t path_len, uint64_t offset, uint8_t *buf, size_t len);
int32_t  bsw_file_read_at(uint64_t handle, uint64_t offset, uint8_t *buf, size_t len);
int32_t  bsw_file_write_at(uint64_t handle, uint64_t offset, const uint8_t *data, size_t len);
uint64_t bsw_file_size(uint64_t handle);
int32_t  bsw_file_truncate(uint64_t handle, uint64_t new_size);
int32_t  bsw_file_flush(uint64_t handle);
int32_t  bsw_file_close(uint64_t handle);

// Registry
int32_t  bsw_reg_read_str(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, uint8_t *out, size_t out_len);
int32_t  bsw_reg_read_hklm_str(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, uint8_t *out, size_t out_len);
int32_t  bsw_reg_write_str(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, const uint8_t *val, size_t val_len);
int32_t  bsw_reg_delete_val(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len);
int32_t  bsw_reg_read_dword(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, uint32_t *val_out, size_t val_len);
int32_t  bsw_reg_write_dword(const uint8_t *subkey, size_t sub_len, const uint8_t *name, size_t name_len, uint32_t val);

// Shell, clipboard, processes, events, scripts, dialogs
int32_t  bsw_clipboard_set(const uint8_t *text, size_t len);
int32_t  bsw_open_url_or_path(const uint8_t *target, size_t len);
int32_t  bsw_launch_game_exe(const uint8_t *exe_path, size_t exe_len, const uint8_t *work_dir, size_t work_len, const uint8_t *steam_appid, size_t appid_len);
uint32_t bsw_launch_game_exe_pid(const uint8_t *exe_path, size_t exe_len, const uint8_t *work_dir, size_t work_len, const uint8_t *steam_appid, size_t appid_len);
uint32_t bsw_launch_detached_proxy(const uint8_t *host_ip, size_t ip_len, const uint8_t *overlay_dir, size_t ov_len, const uint8_t *iqn, size_t iqn_len, uint16_t port, const uint8_t *stop_ev, size_t ev_len);
int32_t  bsw_is_pid_alive(uint32_t pid);
int32_t  bsw_wait_pid(uint32_t pid, uint32_t timeout_ms);
int32_t  bsw_find_running_games(const uint8_t *game_dir, size_t dir_len, uint8_t *out, size_t out_len);
int32_t  bsw_close_pid_graceful(uint32_t pid);

uint64_t bsw_create_event(const uint8_t *name, size_t name_len);
int32_t  bsw_open_and_signal_event(const uint8_t *name, size_t name_len);
int32_t  bsw_event_is_signaled(uint64_t handle);
int32_t  bsw_close_event(uint64_t handle);

uint64_t bsw_sem_create(int32_t initial_count, int32_t max_count);
void     bsw_sem_post(uint64_t handle, int32_t count);
int32_t  bsw_sem_wait(uint64_t handle, uint32_t timeout_ms);
void     bsw_sem_close(uint64_t handle);

int32_t  bsw_is_elevated(void);
int32_t  bsw_relaunch_elevated(void);
void     bsw_msgbox_error(const uint8_t *title, size_t title_len, const uint8_t *msg, size_t msg_len);
int32_t  bsw_run_ps_hidden(const uint8_t *script, size_t script_len, int32_t elevated, uint8_t *out, size_t out_len);
int32_t  bsw_run_diskpart(const uint8_t *script, size_t script_len, uint8_t *err_out, size_t err_cap);
int32_t  bsw_pick_folder(const uint8_t *title, size_t title_len, uint8_t *out, size_t out_len);
int32_t  bsw_pick_file(const uint8_t *title, size_t title_len, const uint8_t *filter_ext, size_t ext_len, uint8_t *out, size_t out_len);
int32_t  bsw_pick_file_in_dir(const uint8_t *title, size_t title_len, const uint8_t *filter_ext, size_t ext_len, const uint8_t *init_dir, size_t dir_len, uint8_t *out, size_t out_len);
int32_t  bsw_notify_drive_change(int32_t added, const uint8_t *root_path, size_t len);
int32_t  bsw_notify_assoc_changed(void);
int32_t  bsw_set_unified_titlebar(uint64_t hwnd_val, float height_pt, float win_w_pt, float tabs_x, float tabs_w, float right_x, float right_w);
int32_t  bsw_set_lanhare_icon(uint64_t hwnd_val);

// Time & sleep
uint64_t bsw_now_ms(void);
int32_t  bsw_local_time_hms(uint8_t *out, size_t out_len);
void     bsw_sleep_ms(uint32_t ms);

#ifdef __cplusplus
}
#endif

#endif
