#pragma once

#include "Drivers/Module/DriverBinary.h"
#include "kernel/interfaces/vfs_file.h"

#include "AIC8800_Protocol.h"
#include "AIC8800_Wpa.h"

#include <stdbool.h>
#include <stdint.h>

 


























 

#define AIC_USB_PID_IN              1u
#define AIC_USB_PID_OUT             0u

 

 


#define AIC_FW_DIR              "/Kernel/Driver/Firmware/AIC8800/"

#define AIC_FW_FILE_ADID        "fw_adid_8800d80_u02.bin"
#define AIC_FW_FILE_PATCH       "fw_patch_8800d80_u02.bin"
#define AIC_FW_FILE_PATCH_EXT   "fw_patch_8800d80_u02_ext"
#define AIC_FW_FILE_FMAC        "fmacfw_8800d80_u02.bin"
#define AIC_FW_FILE_FMAC_H      "fmacfw_8800d80_h_u02.bin"
#define AIC_FW_FILE_PATCH_TABLE "fw_patch_table_8800d80_u02.bin"

 


#define AIC_FW_PATCH_TABLE_MAX  16384u

 

#define AIC_FW_FILE_MAX         0x00100000u  

 


 

 
#define AIC_BRING_POLL_MS         10u
#define AIC_USER_LOCK_WAIT_MS     3000u
#define AIC_RESULTS_LOCK_WAIT_MS  200u
#define AIC_FW_CHUNKS_PER_STEP  64u

 
#define AIC_FW_WRITES_PER_STEP  64u

 

#define AIC_FW_EXT_PATCH_MAX    4u

 
#define AIC_CMD_BUF_MAX         2048u
 




#define AIC_RX_BUF_MAX          20480u
 


#define AIC_RX_CARRY_MAX        8192u
#define AIC_USB_XFER_TIMEOUT_MS 100u
#define AIC_CMD_TIMEOUT_MS      2000u  

 


#define AIC_RX_PER_TICK         16u

 


#define AIC_MAX_MTU             1500u

 


#define AIC_SCAN_WINDOW_MS      3000u
#define AIC_MAX_SCAN_RESULTS    32u

 

#define AIC_CONNECT_TIMEOUT_MS  8000u
#define AIC_EAPOL_START_MS      300u

 

#define AIC_RETRY_INTERVAL_MS   2000u
#define AIC_MAX_ATTEMPTS        6u

 




#define AIC_REBOOT_DELAY_MS     2000u  
#define AIC_REBOOT_WAIT_MS      8000u

 

typedef enum {
    AIC_STAGE_NONE = 0,
    AIC_STAGE_LOADER,  
    AIC_STAGE_FDRV,    
} aic_stage_t;

typedef enum {
    AIC_FW_IDLE = 0,
    AIC_FW_SYS_CONFIG,       
    AIC_FW_PATCH_TABLE,      
    AIC_FW_LOAD_ADID,        
    AIC_FW_LOAD_PATCH,       
    AIC_FW_LOAD_EXT,         
    AIC_FW_PATCH_TABLE_LOAD, 
    AIC_FW_LOAD_FMAC,        
    AIC_FW_PATCH_CONFIG,     
    AIC_FW_START_APP,        
    AIC_FW_DONE,
    AIC_FW_FAILED,
} aic_fw_phase_t;

 
typedef enum {
    AIC_BRING_IDLE = 0,
    AIC_BRING_REBOOT_WAIT,  
    AIC_BRING_STACK_START,  
    AIC_BRING_RF,           
    AIC_BRING_MAC_ADDR,     
    AIC_BRING_RESET,        
    AIC_BRING_VERSION,      
    AIC_BRING_ME_CONFIG,    
    AIC_BRING_CHAN_CONFIG,  
    AIC_BRING_START,        
    AIC_BRING_COEX,         
    AIC_BRING_ADD_IF,       
    AIC_BRING_DONE,
    AIC_BRING_FAILED,
} aic_bring_phase_t;

typedef enum {
    AIC_CONN_NONE = 0,
    AIC_CONN_CONNECTING,  
    AIC_CONN_4WAY,        
    AIC_CONN_ASSOCIATED,  
    AIC_CONN_FAILED,
} aic_conn_state_t;

 









typedef struct {
    uint8_t  ep;          
    uint16_t mps;
    bool     present;
    bool     pending;     
    bool     use_async;   
     



    bool     ring_ready;
    uint8_t *dma;         
    uint64_t dma_phys;
    uint8_t *dma_base;    
    uint32_t dma_base_size;
    uint8_t *sync_buf;    
     

    uint8_t *carry;       
    uint32_t carry_len;
    uint32_t carry_need;
} aic_rx_pipe_t;

typedef struct {
     
    bool     attached;
    uint16_t pid;
    uint8_t  addr;
    uint8_t  interface;
     

    uint8_t  ep_out;
    uint16_t ep_out_mps;
     

    uint8_t  ep_out_data;
    uint16_t ep_out_data_mps;
    bool (*submit_bulk)(uint8_t addr, uint8_t endpoint, uint16_t max_packet_size,
                        uint8_t pid, void *data, uint32_t length);
     



    bool (*submit_bulk_timeout)(uint8_t addr, uint8_t endpoint,
                                uint16_t max_packet_size, uint8_t pid,
                                void *data, uint32_t length,
                                uint32_t timeout_ms);
     


    bool (*submit_in_async)(uint8_t addr, uint8_t ep_num,
                            uint16_t max_packet_size, void *dma_buf,
                            uint64_t dma_phys, uint16_t length);
    int  (*check_in_event)(uint8_t addr, uint8_t ep_num);

    aic_stage_t stage;

     

    bool     cmd_busy;
    uint16_t wait_cfm_id;
    uint16_t cfm_len;
    uint16_t cfm_cap;
    void    *cfm_buf;
    bool     cfm_received;

     



    bool     rx_busy;

     







    aic_rx_pipe_t rx_cfg;
    aic_rx_pipe_t rx_data;

     
    aic_fw_phase_t fw_phase;
    const char *fw_last_error;  
    uint32_t fw_attempts;
    uint64_t fw_last_attempt;  
    bool     fw_done;
    uint8_t  chip_id;
    uint8_t  chip_mcu_id;
    uint32_t fw_version;
    uint32_t addr_adid;
    uint32_t addr_patch;
     

    uint32_t ext_patch_nb;
    uint32_t ext_patch_id[AIC_FW_EXT_PATCH_MAX];
    uint32_t ext_patch_addr[AIC_FW_EXT_PATCH_MAX];
    uint32_t ext_patch_index;
     

    uint32_t reset_addr;
    uint32_t reset_val;
    uint32_t adid_flag_addr;
    uint32_t adid_flag;
    uint8_t *patch_table;      
    uint32_t patch_table_len;
     


    uint32_t pt_off;
    uint32_t pt_pair;

     
    vfs_file_t file;
    bool     file_open;
    uint32_t file_off;
    uint32_t file_size;
    uint32_t file_addr;

     
    aic_bring_phase_t bring_phase;
    const char *bring_last_error;  
    uint32_t bring_attempts;
    uint64_t bring_last_attempt;  
    uint64_t reboot_ticks;       
    uint64_t last_bring_poll;    
    uint8_t  vif_idx;
    uint8_t  mac[AIC_MAC_ADDR_LEN];
    bool     band_5g;   
    bool     ready;  

     
    bool     scanning;
    uint64_t scan_deadline;
    driver_wifi_scan_result_t scan_results[AIC_MAX_SCAN_RESULTS];
    uint16_t scan_freq[AIC_MAX_SCAN_RESULTS];  
     
    uint8_t  scan_rsn_group[AIC_MAX_SCAN_RESULTS];
    uint8_t  scan_rsn_ok[AIC_MAX_SCAN_RESULTS];
    uint32_t scan_result_count;

     
    aic_conn_state_t conn;
    char     ssid[DRIVER_WIFI_SSID_MAX + 1u];
    char     psk[64];       
    uint8_t  bssid[AIC_MAC_ADDR_LEN];
    uint8_t  ap_idx;        
    uint16_t center_freq;
    bool     wpa_enabled;   
    bool     connect_open;  
    bool     port_opened;   
    uint8_t  port_attempts;
    uint64_t connect_deadline;

     
    driver_nic_rx_callback_t rx_callback;
} aic_state_t;

extern aic_state_t g_aic;

 
extern const driver_binary_t *g_aic_api;

 

 
void aic_msleep(uint32_t ms);

 

static inline uint16_t aic_rd16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static inline uint32_t aic_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void aic_wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void aic_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void aic_memcpy(void *dst, const void *src, uint32_t n)
{
    if (g_aic_api != NULL && g_aic_api->memcpy != NULL) {
        (void)g_aic_api->memcpy(dst, src, (size_t)n);
        return;
    }
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (uint32_t i = 0u; i < n; ++i) {
        d[i] = s[i];
    }
}

static inline void aic_memset(void *dst, uint8_t value, uint32_t n)
{
    if (g_aic_api != NULL && g_aic_api->memset != NULL) {
        (void)g_aic_api->memset(dst, value, (size_t)n);
        return;
    }
    uint8_t *d = (uint8_t *)dst;
    for (uint32_t i = 0u; i < n; ++i) {
        d[i] = value;
    }
}

static inline bool aic_memequal(const void *a, const void *b, uint32_t n)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (uint32_t i = 0u; i < n; ++i) {
        if (pa[i] != pb[i]) {
            return false;
        }
    }
    return true;
}

static inline uint32_t aic_strnlen(const char *s, uint32_t max)
{
    uint32_t n = 0u;
    while (n < max && s[n] != '\0') {
        ++n;
    }
    return n;
}

 




bool aic_lock_try(void);
void aic_unlock(void);

 
bool aic_usb_bulk(uint8_t endpoint, uint16_t mps, uint8_t pid,
                  void *data, uint32_t length);

 

bool aic_cmd_nowait(uint16_t msg_id, uint16_t dest_id,
                    const void *param, uint16_t param_len);

 



bool aic_cmd(uint16_t msg_id, uint16_t expect_cfm_id, uint16_t dest_id,
             const void *param, uint16_t param_len,
             void *cfm_out, uint16_t cfm_cap, uint32_t timeout_ms);

 
uint32_t aic_ms_since(uint64_t since_ticks, uint32_t fallback);
uint64_t aic_now_ticks(void);

 

void aic_pump(uint32_t max_transfers);

 





void aic_tick(void);

 

 



bool aic_fw_loaded_this_boot(void);
 
bool aic_fw_send_reboot(void);

void aic_fw_reset(void);
 


void aic_fw_step(void);

 

void aic_bring_reset(void);
void aic_bring_step(void);
 


void aic_conn_tick(void);
bool aic_scan_start(void);
uint32_t aic_scan_results_copy(driver_wifi_scan_result_t *out, uint32_t max_count);
bool aic_connect(const char *ssid, const char *psk);
void aic_disconnect(void);
bool aic_mm_key_add(uint8_t key_idx, uint8_t sta_idx, const uint8_t *key,
                    uint8_t key_len, uint8_t cipher_suite, bool pairwise);
void aic_mm_disconnect(void);
 
void aic_handle_scan_done(void);

 
void aic_handle_scan_result(const uint8_t *payload, uint16_t len);
void aic_handle_connect_ind(const uint8_t *payload, uint16_t len);
void aic_handle_disconnect_ind(const uint8_t *payload, uint16_t len);

 

 
bool aic_tx_eth(const uint8_t *frame, uint16_t frame_len);
 


void aic_rx_data_packet(const uint8_t *usb_packet, uint32_t usb_len);

 

 



bool aic_wpa_keys_installed(void);
