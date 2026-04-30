/*
 * ai_learn.h — M20 AI User Behavior Learning and Predictive Prelaunch
 *
 * Provides:
 *  - Local app-launch sequence ring buffer
 *  - Frequency table for next-app prediction
 *  - Predictive prelaunch advisor with CPU budget gate
 *  - Adaptive notification backoff policy
 *  - Domain-level opt-out integration (blocks learning when opted out)
 */

#ifndef AI_LEARN_H
#define AI_LEARN_H

#include "types.h"

#define AI_LEARN_SEQ_SIZE       32u   /* ring buffer entries                  */
#define AI_LEARN_APP_TABLE      16u   /* distinct trackable app IDs           */
#define AI_LEARN_BUDGET_CYCLES  256u  /* max inference cycles per prediction  */
#define AI_LEARN_NOTIF_PERIOD   8u    /* events between notification checks   */
#define AI_LEARN_NOTIF_MAX      4u    /* max notifications per period         */

/* Learning domain bit (extends AI_PRIV_DOMAIN_* from ai_privacy.h) */
#define AI_PRIV_DOMAIN_LEARN    (1u << 3)

/* IPC operation codes for IPC_EP_AI_LEARN */
#define AI_LEARN_OP_RECORD      0x01u
#define AI_LEARN_OP_PREDICT     0x02u
#define AI_LEARN_OP_SET_OPTOUT  0x03u
#define AI_LEARN_OP_NOTIF_QUERY 0x04u
#define AI_LEARN_OP_STATS       0x05u

typedef struct {
    u32 sequences;          /* total launch events recorded                  */
    u32 predictions;        /* total prediction requests served               */
    u32 launches_prewarmed; /* launches that matched a prediction             */
    u32 notif_adjustments;  /* times adaptive backoff was recalculated        */
    u32 optouts;            /* recording attempts blocked by opt-out          */
    u32 budget_exceeded;    /* prediction attempts rejected for budget        */
} ai_learn_stats_t;

void ai_learn_init(void);
int  ai_learn_record_launch(u32 app_id);
int  ai_learn_predict_next(u32 current_app_id, u32 *out_app_id);
int  ai_learn_set_optout(u32 domain_mask, u32 enabled);
int  ai_learn_notify_adjust(u32 *out_backoff_ms);
void ai_learn_get_stats(ai_learn_stats_t *out);

#endif /* AI_LEARN_H */
