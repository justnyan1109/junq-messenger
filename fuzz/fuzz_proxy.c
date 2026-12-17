#include "fuzz.h"

#include "junq/blind.h"
#include "junq/bs_params_net.h"
#include "junq/bs_sync_net.h"
#include "junq/proxy.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    junq_proxy_frame frame;
    junq_proxy_target target;
    junq_proxy_session_info session;
    junq_blind_msg blind_msg;
    junq_bs_sync_msg sync_msg;
    junq_storage_params params;
    const uint8_t *payload = NULL;
    size_t payload_len = 0u;
    size_t consumed = 0u;
    uint8_t salt[JUNQ_STORAGE_SALT_MAX];
    size_t salt_len = 0u;

    if (data == NULL) {
        return 0;
    }
    if (junq_proxy_frame_decode(data, size, &frame, &consumed) == JUNQ_OK) {
        (void)junq_proxy_open_session(&frame, &session);
    }
    (void)junq_proxy_target_decode(data, size, &target);
    (void)junq_blind_msg_decode(data, size, &blind_msg, &payload,
                                &payload_len);
    (void)junq_blind_first_contact_decode(data, size, salt, sizeof(salt),
                                          &salt_len);
    (void)junq_bs_sync_msg_decode(data, size, &sync_msg, &payload,
                                  &payload_len);
    if (size == JUNQ_BS_PARAMS_WIRE_SIZE) {
        (void)junq_bs_params_decode(data, &params);
    }
    return 0;
}
