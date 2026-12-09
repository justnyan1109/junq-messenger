#include "fuzz.h"

#include <string.h>

#include "junq/identity.h"
#include "junq/service.h"
#include "junq/transport.h"

static junq_loopback_net *net;
static junq_transport *transport;
static junq_service *service;
static int initialized;

static void init_service(void)
{
    junq_identity identity;
    junq_node_id id;
    junq_service_config config;

    if (initialized) {
        return;
    }
    initialized = 1;
    if (junq_crypto_init() != JUNQ_OK ||
        junq_identity_generate(&identity) != JUNQ_OK) {
        return;
    }
    memset(&id, 0, sizeof(id));
    id.bytes[0] = 0x42u;
    id.bytes[31] = 0x24u;
    net = junq_loopback_net_new(1u);
    if (net == NULL) {
        return;
    }
    transport = junq_loopback_transport_new(net, &id, JUNQ_ROLE_RELAY);
    if (transport == NULL) {
        return;
    }
    memset(&config, 0, sizeof(config));
    config.identity = &identity;
    config.transport = transport;
    config.roles = JUNQ_ROLE_RELAY;
    config.tofu_trust = 1;
    config.trust_min_score = 1u;
    config.trust_initial_score = 2u;
    service = junq_service_new(&config);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_service();
    if (service == NULL || data == NULL) {
        return 0;
    }
    (void)junq_service_trust_import(service, data, size, 1000u);
    return 0;
}
