// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include "tsra_pkcs11_compat.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

/*
 * HSM-binding layer: the only place that calls tsra_* and the only place that
 * translates tsra_status into CK_RV (via tsra_pkcs11_status.h).
 */

/*
 * Enumerate TSRA partitions into g_tsra_pkcs11.slots[] and set g_tsra_pkcs11.slot_count.
 * Returns the number of slots (>= 0), or -1 on error. A partition that fails to
 * describe itself is skipped rather than failing the whole enumeration.
 */
int32_t tsra_pkcs11_hsm_enumerate_slots(void);

/*
 * Log a user into `slot`: open the partition, and under the flock of the
 * slot's resiliency directory verify the PIN on a provisioned partition or
 * provision it (after power-on with the owner backup key, after a reset with
 * the stored masked one), register the SDK's resiliency callbacks with that
 * credential, and open a session. `pin` is the 16-byte credential PIN
 * (tsra_pkcs11_pin_normalise), or NULL for the configured default PIN. On
 * success writes the TSRA session handle to *out_session. Reloads the
 * configuration and reads the owner backup key before the device session
 * opens, and fails closed with CKR_FUNCTION_FAILED when either is unusable
 * (tsra_pkcs11_config.h), even on a provisioned partition; so it does when
 * the resiliency directory is unusable, when a provisioned or reset partition
 * has no stored masked owner backup key, and when the endorsement key files
 * are not one P-384 pair. A device failure is CKR_DEVICE_ERROR. A wrong PIN
 * is CKR_FUNCTION_FAILED, and so is a read or write in the resiliency
 * directory that fails inside the SDK (the debug line tells them apart).
 */
CK_RV tsra_pkcs11_hsm_login(CK_SLOT_ID slot, const CK_BYTE *pin, uint32_t *out_session);

/* Close a previously opened TSRA session (no-op if 0). */
void tsra_pkcs11_hsm_logout(uint32_t hsm_session);

/* Close every open partition handle. Called from C_Finalize. */
void tsra_pkcs11_hsm_close_all(void);

#ifdef __cplusplus
}
#endif
