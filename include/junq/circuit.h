#ifndef JUNQ_CIRCUIT_H
#define JUNQ_CIRCUIT_H

#include <stddef.h>
#include <stdint.h>

#include "junq/client.h"
#include "junq/crypto.h"
#include "junq/identity.h"
#include "junq/onion.h"
#include "junq/policy.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_CIRCUIT_MAX_HOPS JUNQ_ONION_MAX_HOPS
#define JUNQ_CIRCUIT_ID_SIZE 16u
#define JUNQ_CIRCUIT_DEFAULT_TTL_MS 60000u
#define JUNQ_CIRCUIT_REKEY_INTERVAL_MS 30000u
#define JUNQ_CIRCUIT_REKEY_RETRY_MS 5000u
#define JUNQ_CIRCUIT_REKEY_MAX_RETRIES 2u
#define JUNQ_CIRCUIT_REKEY_ACK_SIZE (JUNQ_CIRCUIT_ID_SIZE + 8u + 1u)
#define JUNQ_CIRCUIT_REOPEN_BACKOFF_MS 2000u
#define JUNQ_CIRCUIT_REOPEN_BACKOFF_MAX_MS 60000u
/* Accounts for up to 3 relay hops with 1-3 s randomized forwarding delays. */
#define JUNQ_CIRCUIT_READY_TIMEOUT_MS 25000u

typedef struct junq_circuit_rekey_state {
    uint8_t cell_id[JUNQ_CIRCUIT_MAX_HOPS][JUNQ_CELL_ID_SIZE];
    uint8_t kem_ct[JUNQ_CIRCUIT_MAX_HOPS][JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t key[JUNQ_CIRCUIT_MAX_HOPS][JUNQ_KEY_SIZE];
    uint64_t seq_base;
    uint64_t started_ms;
    uint64_t deadline_ms;
    uint32_t generation;
    uint32_t acked;
    uint8_t retries;
    uint8_t hops;
    int pending;
} junq_circuit_rekey_state;

typedef struct junq_circuit {
    uint8_t circuit_id[16];
    junq_onion_route route;
    junq_policy policy;
    uint8_t data_key[JUNQ_CIRCUIT_MAX_HOPS][JUNQ_KEY_SIZE];
    uint8_t reverse_key[JUNQ_CIRCUIT_MAX_HOPS][JUNQ_KEY_SIZE];
    junq_circuit_rekey_state rekey;
    uint64_t expires_ms;
    uint64_t next_seq;
    uint64_t next_rekey_ms;
    uint64_t next_reopen_ms;
    uint64_t ready_deadline_ms;
    uint32_t key_generation;
    uint32_t reopen_attempts;
    int active;
    int ready;
    int auto_reopen;
} junq_circuit;

/*
 * Builds and sends a circuit setup through route->hops. The entry layer
 * carries one Argon2id route ticket; subsequent data/cover cells carry only
 * circuit_id + seq. The final relay sends CIRCUIT_READY to the client; a
 * service with on_circuit_ready must mark the circuit ready. There is no
 * automatic retry: if no ready arrives, call open again with a new timeout.
 */
junq_status junq_circuit_open(junq_client *client,
                             const junq_onion_route *route, uint64_t now_ms,
                             junq_circuit *out_circuit);

/*
 * Same as junq_circuit_open, but uses a caller-provided non-zero circuit_id.
 * Useful when the caller must announce an admission token for that circuit
 * id to the next hop before sending the setup cell (federation sync peers).
 */
junq_status junq_circuit_open_with_id(junq_client *client,
                                      const junq_onion_route *route,
                                      uint64_t now_ms,
                                      const uint8_t circuit_id[16],
                                      junq_circuit *out_circuit);

junq_status junq_circuit_send(junq_client *client, junq_circuit *circuit,
                              const junq_identity *recipient,
                              const uint8_t *message, size_t message_len,
                              uint64_t now_ms);

junq_status junq_circuit_send_cover(junq_client *client,
                                    junq_circuit *circuit, uint64_t now_ms);

/*
 * Sends an opaque proxy frame (junq_proxy_frame encoding, including padded/
 * COVER frames) over a ready circuit to its exit service. The payload is
 * delivered to the exit service's on_proxy_frame callback; COVER frames are
 * dropped by the exit service without invoking application handlers.
 */
junq_status junq_circuit_send_proxy(junq_client *client,
                                    junq_circuit *circuit,
                                    const uint8_t *frame, size_t frame_len,
                                    uint64_t now_ms);

/* Best-effort circuit teardown; relays drop their state hop by hop. */
junq_status junq_circuit_close(junq_client *client, junq_circuit *circuit,
                               uint64_t now_ms);

/*
 * Starts key rotation. Sends one KEM-based rekey cell per hop over the
 * existing circuit (no extra PoW) and keeps using the current keys until the
 * final relay's ACK is applied via junq_circuit_on_rekey_ack. Relays keep the
 * previous key for a short grace window. There is no automatic retry here;
 * call junq_circuit_tick for retry and timed rotation.
 */
junq_status junq_circuit_rekey(junq_client *client, junq_circuit *circuit,
                               uint64_t now_ms);

/*
 * Drives timed rotation and rekey retry. When no rekey is pending, starts one
 * once next_rekey_ms is reached. While pending, resends the same cells until
 * the ACK is applied or the retry budget is exhausted (old keys stay active).
 * With auto_reopen set, a failed rekey, an expired circuit, or a missing
 * CIRCUIT_READY after the setup timeout is replaced by a fresh setup on the
 * same route, which pays one new route ticket. Failed attempts use
 * exponential backoff.
 */
junq_status junq_circuit_tick(junq_client *client, junq_circuit *circuit,
                              uint64_t now_ms);

/*
 * Enables replacement of a failed/expired circuit through junq_circuit_open
 * on the same route. Disabled by default; the caller must pump the transport
 * and wait for the new CIRCUIT_READY before sending.
 */
void junq_circuit_set_auto_reopen(junq_circuit *circuit, int enabled);

/*
 * Applies a rekey ACK payload (circuit_id + generation) received as a control
 * envelope. Switches to the pending keys when they match the pending rekey.
 */
junq_status junq_circuit_on_rekey_ack(junq_circuit *circuit,
                                      const uint8_t *payload,
                                      size_t payload_len, uint64_t now_ms);

/* 1 after the final relay's CIRCUIT_READY has been observed. */
int junq_circuit_is_ready(const junq_circuit *circuit);

/*
 * Unwraps a reverse-path circuit packet (magic JCR1, see circuit_wire.h)
 * with this circuit's per-hop reverse keys in route order 0..n-1 and copies
 * the final opaque payload (for example, a junq_proxy_frame) to out.
 */
junq_status junq_circuit_reverse_open(const junq_circuit *circuit,
                                      const uint8_t *packet,
                                      size_t packet_len, uint8_t *out,
                                      size_t cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_CIRCUIT_H */
