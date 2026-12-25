#pragma once

#include <stdbool.h>
#include <stdint.h>

 























typedef enum {
    AIC_WPA_IDLE = 0,
    AIC_WPA_WAIT_M1,  
    AIC_WPA_WAIT_M3,  
    AIC_WPA_DONE,     
    AIC_WPA_FAILED,
} aic_wpa_state_t;

 

#define AIC_RSN_GROUP_NONE  0u
#define AIC_RSN_GROUP_CCMP  4u  
#define AIC_RSN_GROUP_TKIP  2u  

 



bool aic_wpa_rsn_usable(const uint8_t *rsn_ie, uint32_t ie_len,
                        uint8_t *group_out);

 

void aic_wpa_set_group_cipher(uint8_t group);

 





bool aic_wpa_start(const char *psk, const uint8_t *ssid, uint32_t ssid_len,
                   const uint8_t *bssid, const uint8_t *own_mac);

void aic_wpa_stop(void);
aic_wpa_state_t aic_wpa_state(void);

 
bool aic_wpa_recv(const uint8_t *eth_frame, uint16_t frame_len);

 


void aic_wpa_tick(void);

 


const uint8_t *aic_wpa_rsn_ie(uint32_t *out_len);
