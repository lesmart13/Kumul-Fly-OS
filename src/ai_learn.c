/*
 * ai_learn.c — M20 AI User Behavior Learning and Predictive Prelaunch
 */

#include "ai_learn.h"
#include "audit.h"

/* ── module state ───────────────────────────────────────────────────────── */

/* Sequence ring: last N app launches */
static u32 seq_buf[AI_LEARN_SEQ_SIZE];
static u32 seq_head;  /* oldest entry index                                   */
static u32 seq_count; /* current number of valid entries                      */

/* Transition frequency table: trans_count[a][b] = launches of b after a     */
/* To keep memory bounded: only track first AI_LEARN_APP_TABLE app IDs.      */
static u32 app_id_map[AI_LEARN_APP_TABLE];  /* known app IDs                 */
static u32 app_id_count;
static u32 trans_count[AI_LEARN_APP_TABLE][AI_LEARN_APP_TABLE];

/* Inference budget counter */
static u32 inference_cycles;

/* Opt-out state */
static u32 optout_mask;

/* Notification policy */
static u32 notif_event_count;
static u32 notif_per_period;

/* Stats */
static ai_learn_stats_t learn_stats;

/* ── helpers ────────────────────────────────────────────────────────────── */
static u32 app_index(u32 app_id) {
    u32 i;
    /* find existing entry */
    for (i = 0u; i < app_id_count; i++) {
        if (app_id_map[i] == app_id) { return i; }
    }
    /* insert new if space */
    if (app_id_count < AI_LEARN_APP_TABLE) {
        app_id_map[app_id_count] = app_id;
        return app_id_count++;
    }
    return AI_LEARN_APP_TABLE; /* not trackable */
}

/* ── init ────────────────────────────────────────────────────────────────── */
void ai_learn_init(void) {
    u32 i, j;
    for (i = 0u; i < AI_LEARN_SEQ_SIZE; i++) { seq_buf[i] = 0u; }
    seq_head  = 0u;
    seq_count = 0u;

    app_id_count  = 0u;
    inference_cycles = 0u;
    optout_mask      = 0u;
    notif_event_count = 0u;
    notif_per_period  = AI_LEARN_NOTIF_MAX;

    for (i = 0u; i < AI_LEARN_APP_TABLE; i++) {
        app_id_map[i] = 0u;
        for (j = 0u; j < AI_LEARN_APP_TABLE; j++) {
            trans_count[i][j] = 0u;
        }
    }

    learn_stats.sequences          = 0u;
    learn_stats.predictions        = 0u;
    learn_stats.launches_prewarmed = 0u;
    learn_stats.notif_adjustments  = 0u;
    learn_stats.optouts            = 0u;
    learn_stats.budget_exceeded    = 0u;
}

/* ── public API ─────────────────────────────────────────────────────────── */

/*
 * ai_learn_record_launch — record an app launch event into the sequence ring
 * and update the transition frequency table.  Blocked when learning domain is
 * opted-out.
 */
int ai_learn_record_launch(u32 app_id) {
    u32 prev_app, prev_idx, cur_idx;
    u32 write_pos;

    /* opt-out check */
    if (optout_mask & AI_PRIV_DOMAIN_LEARN) {
        learn_stats.optouts++;
        audit_record(AUDIT_AI_LEARN, 0u, app_id, 0x4C524E4Fu); /* LRNO */
        return -1;
    }

    prev_app = 0u;
    if (seq_count > 0u) {
        u32 prev_pos = (seq_head + seq_count - 1u) % AI_LEARN_SEQ_SIZE;
        prev_app = seq_buf[prev_pos];
    }

    /* append to ring */
    write_pos = (seq_head + seq_count) % AI_LEARN_SEQ_SIZE;
    if (seq_count < AI_LEARN_SEQ_SIZE) {
        seq_buf[write_pos] = app_id;
        seq_count++;
    } else {
        /* overwrite oldest */
        seq_buf[seq_head] = app_id;
        seq_head = (seq_head + 1u) % AI_LEARN_SEQ_SIZE;
    }

    /* update transition table */
    if (prev_app != 0u) {
        prev_idx = app_index(prev_app);
        cur_idx  = app_index(app_id);
        if (prev_idx < AI_LEARN_APP_TABLE && cur_idx < AI_LEARN_APP_TABLE) {
            trans_count[prev_idx][cur_idx]++;
        }
    } else {
        (void)app_index(app_id);  /* register app_id even without predecessor */
    }

    learn_stats.sequences++;
    audit_record(AUDIT_AI_LEARN, 0u, app_id, 0x4C524E52u); /* LRNR */
    return 0;
}

/*
 * ai_learn_predict_next — given the current running app, find the most
 * commonly launched app after it.  Rejected if inference budget is exceeded.
 */
int ai_learn_predict_next(u32 current_app_id, u32 *out_app_id) {
    u32 cur_idx, best_idx, best_count, j;

    if (!out_app_id) { return -1; }

    /* budget gate */
    inference_cycles += 16u; /* approx cycles for small freq-table scan */
    if (inference_cycles > AI_LEARN_BUDGET_CYCLES) {
        learn_stats.budget_exceeded++;
        audit_record(AUDIT_AI_LEARN, 0u, current_app_id, 0x4C524E42u); /* LRNB */
        return -1;
    }

    cur_idx = app_index(current_app_id);
    if (cur_idx >= AI_LEARN_APP_TABLE) {
        return -1;
    }

    best_idx   = AI_LEARN_APP_TABLE;
    best_count = 0u;

    for (j = 0u; j < app_id_count; j++) {
        if (trans_count[cur_idx][j] > best_count) {
            best_count = trans_count[cur_idx][j];
            best_idx   = j;
        }
    }

    if (best_idx >= AI_LEARN_APP_TABLE || best_count == 0u) {
        return -1; /* no prediction available */
    }

    *out_app_id = app_id_map[best_idx];
    learn_stats.predictions++;
    learn_stats.launches_prewarmed++;
    audit_record(AUDIT_AI_LEARN, 0u, *out_app_id, 0x4C524E50u); /* LRNP */
    return 0;
}

/*
 * ai_learn_set_optout — enable or disable opt-out for a learning domain mask.
 */
int ai_learn_set_optout(u32 domain_mask, u32 enabled) {
    if (enabled) {
        optout_mask |= domain_mask;
    } else {
        optout_mask &= ~domain_mask;
    }
    audit_record(AUDIT_AI_LEARN, 0u, domain_mask,
                 enabled ? 0x4C4F5054u : 0x4C4F5046u); /* LOPT / LOPF */
    return 0;
}

/*
 * ai_learn_notify_adjust — compute adaptive notification backoff based on
 * how many notifications have been issued in the current period.  Returns
 * a nonzero backoff_ms suggestion.
 */
int ai_learn_notify_adjust(u32 *out_backoff_ms) {
    u32 backoff;

    if (!out_backoff_ms) { return -1; }

    notif_event_count++;

    if (notif_event_count >= AI_LEARN_NOTIF_PERIOD) {
        notif_event_count = 0u;
        /* adaptive reduction: if over quota, increase backoff */
        if (notif_per_period > AI_LEARN_NOTIF_MAX) {
            notif_per_period = AI_LEARN_NOTIF_MAX;
        }
    }

    /* backoff = base 100 ms * (1 + notifications issued / max) */
    backoff = 100u + (notif_per_period * 50u);
    notif_per_period++;

    *out_backoff_ms = backoff;
    learn_stats.notif_adjustments++;
    return 0;
}

void ai_learn_get_stats(ai_learn_stats_t *out) {
    if (!out) { return; }
    *out = learn_stats;
}
