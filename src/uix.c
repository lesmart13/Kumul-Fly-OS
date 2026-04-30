/*
 * uix.c — Phase 8 adaptive UI/UX runtime implementation
 */

#include "uix.h"
#include "audit.h"

static uix_status_t uix_status;
static uix_policy_t uix_policy_active;
static uix_policy_t uix_policy_prev;

static u32 uix_count_a11y_flags(const uix_policy_t *p)
{
    u32 total = 0;
    if (!p) {
        return 0;
    }
    if (p->high_contrast) {
        total++;
    }
    if (p->reduced_motion) {
        total++;
    }
    if (p->screen_reader_hints) {
        total++;
    }
    if (p->focus_ring_strong) {
        total++;
    }
    return total;
}

static int uix_policy_valid(const uix_policy_t *p)
{
    if (!p) {
        return 0;
    }
    if (p->adaptive_enabled > 1u ||
        p->gesture_enabled > 1u ||
        p->voice_enabled > 1u ||
        p->command_enabled > 1u ||
        p->high_contrast > 1u ||
        p->reduced_motion > 1u ||
        p->screen_reader_hints > 1u ||
        p->focus_ring_strong > 1u) {
        return 0;
    }
    if (!p->gesture_enabled && !p->voice_enabled && !p->command_enabled) {
        return 0;
    }
    if (p->layout_columns < 4u || p->layout_columns > 24u) {
        return 0;
    }
    if (p->layout_density < 1u || p->layout_density > 3u) {
        return 0;
    }
    if (p->layout_reflow_mode > 2u) {
        return 0;
    }
    if (p->text_scale_pct < 100u || p->text_scale_pct > 220u) {
        return 0;
    }
    if (uix_count_a11y_flags(p) < 2u) {
        return 0;
    }
    return 1;
}

static void uix_sync_status_policy(void)
{
    uix_status.policy = uix_policy_active;
}

void uix_init(void)
{
    uix_policy_active.adaptive_enabled = 1u;
    uix_policy_active.gesture_enabled = 1u;
    uix_policy_active.voice_enabled = 1u;
    uix_policy_active.command_enabled = 1u;
    uix_policy_active.layout_columns = 12u;
    uix_policy_active.layout_density = 2u;
    uix_policy_active.layout_reflow_mode = 1u;
    uix_policy_active.text_scale_pct = 110u;
    uix_policy_active.high_contrast = 1u;
    uix_policy_active.reduced_motion = 1u;
    uix_policy_active.screen_reader_hints = 1u;
    uix_policy_active.focus_ring_strong = 1u;

    uix_policy_prev = uix_policy_active;

    uix_status.adaptive_profile = 1u;
    uix_status.usage_samples = 0u;
    uix_status.adaptation_switches = 0u;
    uix_status.gesture_events = 0u;
    uix_status.voice_events = 0u;
    uix_status.command_events = 0u;
    uix_status.layout_applies = 0u;
    uix_status.layout_customizations = 0u;
    uix_status.a11y_checks = 0u;
    uix_status.a11y_pass = 0u;
    uix_status.a11y_assists = 0u;
    uix_sync_status_policy();
}

int uix_query_status(uix_status_t *out)
{
    if (!out) {
        return -1;
    }
    *out = uix_status;
    return 0;
}

int uix_query_policy(uix_policy_t *out)
{
    if (!out) {
        return -1;
    }
    *out = uix_policy_active;
    return 0;
}

int uix_set_policy(const uix_policy_t *in)
{
    if (!uix_policy_valid(in)) {
        return -1;
    }
    uix_policy_prev = uix_policy_active;
    uix_policy_active = *in;
    uix_sync_status_policy();
    audit_record(AUDIT_UIX, 0, 0, 0x504F4C59u); /* POLY */
    return 0;
}

int uix_rollback_policy(void)
{
    uix_policy_t tmp = uix_policy_active;
    uix_policy_active = uix_policy_prev;
    uix_policy_prev = tmp;
    uix_sync_status_policy();
    audit_record(AUDIT_UIX, 0, 0, 0x524F4C4Cu); /* ROLL */
    return 0;
}

int uix_feed_usage(const uix_usage_req_t *req)
{
    u32 new_profile;

    if (!req) {
        return -1;
    }

    uix_status.usage_samples++;
    new_profile = uix_status.adaptive_profile;

    if (!uix_policy_active.adaptive_enabled) {
        return 0;
    }

    if (req->error_count > 3u) {
        new_profile = 0u; /* comfort mode */
    } else if (req->dwell_ms < 300u && req->action_cluster >= 70u) {
        new_profile = 2u; /* expert mode */
    } else {
        new_profile = 1u; /* balanced mode */
    }

    if (new_profile != uix_status.adaptive_profile) {
        uix_status.adaptation_switches++;
        uix_status.adaptive_profile = new_profile;
    }

    audit_record(AUDIT_UIX, 0, req->action_cluster, 0x41444150u); /* ADAP */
    return 0;
}

int uix_input_event(u32 modality, u32 intent_hash)
{
    (void)intent_hash;

    if (modality == UIX_INPUT_GESTURE) {
        if (!uix_policy_active.gesture_enabled) {
            return -1;
        }
        uix_status.gesture_events++;
    } else if (modality == UIX_INPUT_VOICE) {
        if (!uix_policy_active.voice_enabled) {
            return -1;
        }
        uix_status.voice_events++;
    } else if (modality == UIX_INPUT_COMMAND) {
        if (!uix_policy_active.command_enabled) {
            return -1;
        }
        uix_status.command_events++;
    } else {
        return -1;
    }

    audit_record(AUDIT_UIX, 0, intent_hash, 0x494E5054u); /* INPT */
    return 0;
}

int uix_layout_apply(const uix_layout_req_t *req)
{
    if (!req) {
        return -1;
    }
    if (req->widget_count == 0u || req->widget_count > 256u) {
        return -1;
    }

    uix_status.layout_applies++;
    if ((req->flags & 0x1u) != 0u) {
        uix_status.layout_customizations++;
    }

    audit_record(AUDIT_UIX, 0, req->layout_id, 0x4C41594Fu); /* LAYO */
    return 0;
}

int uix_accessibility_probe(const uix_access_req_t *req)
{
    if (!req) {
        return -1;
    }

    uix_status.a11y_checks++;

    if (req->contrast_ok && req->nav_ok && req->semantics_ok &&
        uix_policy_active.screen_reader_hints &&
        uix_policy_active.focus_ring_strong)
    {
        uix_status.a11y_pass++;
        audit_record(AUDIT_UIX, 0, 0, 0x41313159u); /* A11Y */
        return 0;
    }

    uix_status.a11y_assists++;
    audit_record(AUDIT_UIX, 0, 0, 0x41535354u); /* ASST */
    return -1;
}
