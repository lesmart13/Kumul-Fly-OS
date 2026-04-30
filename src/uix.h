/*
 * uix.h — Phase 8 adaptive UI/UX runtime
 *
 * Covers:
 *   - Adaptive interface driven by usage telemetry
 *   - Gesture, voice, and command control channels
 *   - Fully customizable layout policy engine
 *   - Accessibility-first policy and runtime checks
 */

#ifndef UIX_H
#define UIX_H

#include "types.h"

#define UIX_QUERY_STATUS          0x01
#define UIX_QUERY_POLICY          0x02
#define UIX_SET_POLICY            0x03
#define UIX_ROLLBACK_POLICY       0x04
#define UIX_FEED_USAGE            0x10
#define UIX_INPUT_EVENT           0x11
#define UIX_LAYOUT_APPLY          0x12
#define UIX_ACCESSIBILITY_PROBE   0x13

#define UIX_INPUT_GESTURE         0x01
#define UIX_INPUT_VOICE           0x02
#define UIX_INPUT_COMMAND         0x03

typedef struct {
    u32 adaptive_enabled;
    u32 gesture_enabled;
    u32 voice_enabled;
    u32 command_enabled;
    u32 layout_columns;
    u32 layout_density;
    u32 layout_reflow_mode;
    u32 text_scale_pct;
    u32 high_contrast;
    u32 reduced_motion;
    u32 screen_reader_hints;
    u32 focus_ring_strong;
} uix_policy_t;

typedef struct {
    u32 action_cluster;
    u32 dwell_ms;
    u32 error_count;
} uix_usage_req_t;

typedef struct {
    u32 modality;
    u32 intent_hash;
} uix_input_req_t;

typedef struct {
    u32 layout_id;
    u32 widget_count;
    u32 flags;
} uix_layout_req_t;

typedef struct {
    u32 contrast_ok;
    u32 nav_ok;
    u32 semantics_ok;
} uix_access_req_t;

typedef struct {
    u32 adaptive_profile;
    u32 usage_samples;
    u32 adaptation_switches;
    u32 gesture_events;
    u32 voice_events;
    u32 command_events;
    u32 layout_applies;
    u32 layout_customizations;
    u32 a11y_checks;
    u32 a11y_pass;
    u32 a11y_assists;
    uix_policy_t policy;
} uix_status_t;

void uix_init(void);
int uix_query_status(uix_status_t *out);
int uix_query_policy(uix_policy_t *out);
int uix_set_policy(const uix_policy_t *in);
int uix_rollback_policy(void);
int uix_feed_usage(const uix_usage_req_t *req);
int uix_input_event(u32 modality, u32 intent_hash);
int uix_layout_apply(const uix_layout_req_t *req);
int uix_accessibility_probe(const uix_access_req_t *req);

#endif /* UIX_H */
