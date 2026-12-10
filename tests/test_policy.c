#include "junq/policy.h"

#include <string.h>

#include "test.h"

int main(void)
{
    junq_policy policy;

    junq_policy_default(&policy);
    JUNQ_TEST_CHECK_EQ(policy.onion_kem, JUNQ_KEM_X25519_MLKEM768);
    JUNQ_TEST_CHECK_EQ(policy.e2e_kem, JUNQ_KEM_X25519_MLKEM768);
    JUNQ_TEST_CHECK_EQ(policy.e2e_sig, JUNQ_SIG_ED25519_MLDSA65);
    JUNQ_TEST_CHECK_EQ(policy.cell_size, 16384u);
    JUNQ_TEST_CHECK_EQ(junq_policy_validate(&policy), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_policy_max_message(&policy), 6142u);
    JUNQ_TEST_CHECK(junq_policy_max_envelope(&policy) >= 10713u);
    JUNQ_TEST_CHECK_EQ(junq_policy_envelope_size(&policy), 10713u);
    JUNQ_TEST_CHECK_EQ(junq_policy_cell_header_size(&policy), 1149u);
    JUNQ_TEST_CHECK_EQ(junq_policy_onion_layer_overhead(&policy), 1172u);

    memset(&policy, 0, sizeof(policy));
    policy.onion_kem = JUNQ_KEM_X25519;
    policy.e2e_kem = JUNQ_KEM_X25519_MLKEM768;
    policy.e2e_sig = JUNQ_SIG_ED25519_MLDSA65;
    policy.cell_size = 8192u;
    policy.plaintext_size = 2048u;
    policy.hop_count = 3u;
    JUNQ_TEST_CHECK_EQ(junq_policy_validate(&policy), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_policy_max_message(&policy), 2046u);
    JUNQ_TEST_CHECK_EQ(junq_policy_envelope_size(&policy), 6617u);
    JUNQ_TEST_CHECK_EQ(junq_policy_cell_header_size(&policy), 61u);
    JUNQ_TEST_CHECK_EQ(junq_policy_onion_layer_overhead(&policy), 84u);

    memset(&policy, 0, sizeof(policy));
    policy.onion_kem = JUNQ_KEM_X25519;
    policy.e2e_kem = JUNQ_KEM_X25519;
    policy.e2e_sig = JUNQ_SIG_ED25519;
    policy.cell_size = 4096u;
    policy.plaintext_size = 2048u;
    policy.hop_count = 3u;
    JUNQ_TEST_CHECK_EQ(junq_policy_validate(&policy), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_policy_max_message(&policy), 2046u);
    JUNQ_TEST_CHECK_EQ(junq_policy_envelope_size(&policy), 2220u);
    JUNQ_TEST_CHECK_EQ(junq_policy_cell_header_size(&policy), 61u);
    JUNQ_TEST_CHECK_EQ(junq_policy_max_envelope(&policy), 3655u);

    policy.cell_size = 5000u;
    JUNQ_TEST_CHECK_EQ(junq_policy_validate(&policy), JUNQ_ERR_INVALID);
    policy.cell_size = 4096u;
    policy.hop_count = 4u;
    JUNQ_TEST_CHECK_EQ(junq_policy_validate(&policy), JUNQ_ERR_INVALID);
    policy.hop_count = 3u;
    policy.plaintext_size = 4000u;
    JUNQ_TEST_CHECK_EQ(junq_policy_validate(&policy), JUNQ_ERR_LIMIT);
    policy.plaintext_size = 2048u;
    policy.onion_kem = (junq_kem_alg)99;
    JUNQ_TEST_CHECK_EQ(junq_policy_validate(&policy), JUNQ_ERR_UNSUPPORTED);
    JUNQ_TEST_CHECK_EQ(junq_policy_validate(NULL), JUNQ_ERR_INVALID);

    return junq_test_finish("test_policy");
}
