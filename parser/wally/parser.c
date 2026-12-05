/* The plan of parser/c/src/psbt.c, built from libwally-core's PSBT parser instead of our own, so the two can be
 * compared. Only parser_parse: no finalize and no UR. Measurement only, not what the device ships */

#include <string.h>
#include <wally_core.h>
#include <wally_map.h>
#include <wally_psbt.h>
#include <wally_transaction.h>
#include "psbt_parser.h"

#define EXPORT(name) __attribute__((export_name(#name))) name

static uint8_t in_buf[PSBT_MAX];
static plan_t plan;
static const uint8_t exfil_key[9] = {0xfc, 7, 'b', 'i', 't', 'w', 'a', 's', 'm'};

typedef struct {
    int found;
    uint8_t depth;
    uint32_t path[PLAN_MAX_DEPTH];
    const uint8_t *pubkey;
} cand_t;

static uint32_t le32(const uint8_t *b) {
    return b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}

/* The first entry with our fingerprint and a depth that fits, as the C does */
static void keypath(const struct wally_map_item *e, uint32_t fp, cand_t *c) {
    const uint8_t *v = e->value;
    size_t depth = (e->value_len - 4) / 4;
    if (c->found || ((uint32_t)v[0] << 24 | (uint32_t)v[1] << 16 | (uint32_t)v[2] << 8 | v[3]) != fp ||
        depth > PLAN_MAX_DEPTH)
        return;
    c->found = 1;
    c->depth = (uint8_t)depth;
    c->pubkey = e->key;
    for (size_t i = 0; i < depth; i++) c->path[i] = le32(v + 4 + 4 * i);
}

static void bip32_cand(const struct wally_map *m, uint32_t fp, cand_t *c) {
    for (size_t i = 0; i < m->num_items; i++)
        if (m->items[i].key_len == 33) keypath(&m->items[i], fp, c);
}

/* Key-path entries only: libwally keeps the leaf hashes of each key in a parallel map */
static void tap_cand(const struct wally_map *paths, const struct wally_map *hashes, uint32_t fp, cand_t *c) {
    for (size_t i = 0; i < paths->num_items; i++) {
        size_t at;
        if (wally_map_find(hashes, paths->items[i].key, 32, &at) || !at || hashes->items[at - 1].value_len) continue;
        keypath(&paths->items[i], fp, c);
    }
}

static int set_script(plan_script_t *s, const uint8_t *b, size_t n) {
    if (n > PLAN_MAX_SPK) return 0;
    s->len = (uint8_t)n;
    memcpy(s->bytes, b, n);
    return 1;
}

static int is_wpkh(const plan_script_t *s) {
    return (s->len == 22 && s->bytes[0] == 0 && s->bytes[1] == 20) ||
           (s->len == 23 && s->bytes[0] == 0xa9 && s->bytes[1] == 20 && s->bytes[22] == 0x87);
}
static int is_p2tr(const plan_script_t *s) {
    return s->len == 34 && s->bytes[0] == 0x51 && s->bytes[1] == 32;
}
static int is_p2pkh(const plan_script_t *s) {
    return s->len == 25 && s->bytes[0] == 0x76 && s->bytes[1] == 0xa9 && s->bytes[2] == 20 && s->bytes[23] == 0x88 &&
           s->bytes[24] == 0xac;
}
static int is_p2wsh(const plan_script_t *s) {
    return s->len == 34 && s->bytes[0] == 0 && s->bytes[1] == 32;
}

static int parse_input(const struct wally_psbt_input *pi, unsigned int idx, uint32_t fp) {
    plan_input_t *in = &plan.inputs[idx];
    const struct wally_map_item *rs = wally_map_get_integer(&pi->psbt_fields, 0x04);
    const struct wally_map_item *ws = wally_map_get_integer(&pi->psbt_fields, 0x05);
    cand_t bip32 = {0}, tap = {0};
    int finalized = pi->final_witness || wally_map_get_integer(&pi->psbt_fields, 0x07);
    int has_tapsig = !!wally_map_get_integer(&pi->psbt_fields, 0x13);
    int has_merkle = !!wally_map_get_integer(&pi->psbt_fields, 0x18);
    int wpkh_redeem = rs && rs->value_len == 22 && rs->value[0] == 0 && rs->value[1] == 20;
    int wsh_redeem = rs && rs->value_len == 34 && rs->value[0] == 0 && rs->value[1] == 32;
    int signed_by_cand = 0, wsh;
    size_t at;
    /* libwally does not keep whether the field was present, so an explicit 0 reads as absent */
    uint32_t sighash = pi->sighash ? pi->sighash : 0xffffffffu;

    bip32_cand(&pi->keypaths, fp, &bip32);
    tap_cand(&pi->taproot_leaf_paths, &pi->taproot_leaf_hashes, fp, &tap);
    if (bip32.found && !wally_map_find(&pi->signatures, bip32.pubkey, 33, &at) && at) signed_by_cand = 1;
    for (size_t i = 0; i < pi->unknowns.num_items; i++) {
        const struct wally_map_item *e = &pi->unknowns.items[i];
        if (e->key_len == sizeof(exfil_key) + 1 && !memcmp(e->key, exfil_key, sizeof(exfil_key)) &&
            e->key[sizeof(exfil_key)] == 1 && e->value_len != 32)
            return P_ERR_FORMAT;
    }

    if (pi->utxo) {
        if (in->prev_vout >= pi->utxo->num_outputs) return P_ERR_UTXO_MISMATCH;
        uint8_t txid[32];
        if (wally_tx_get_txid(pi->utxo, txid, sizeof(txid)) || memcmp(txid, in->prev_txid, 32))
            return P_ERR_UTXO_MISMATCH;
        const struct wally_tx_output *o = &pi->utxo->outputs[in->prev_vout];
        in->amount = o->satoshi;
        if (!set_script(&in->spk, o->script, o->script_len)) return P_ERR_UNSUPPORTED;
    }
    if (pi->witness_utxo) {
        plan_input_t prev = *in;
        if (pi->witness_utxo->script_len > PLAN_MAX_SPK) return P_ERR_UNSUPPORTED;
        in->amount = pi->witness_utxo->satoshi;
        memset(&in->spk, 0, sizeof(in->spk));
        set_script(&in->spk, pi->witness_utxo->script, pi->witness_utxo->script_len);
        if (pi->utxo && (prev.amount != in->amount || memcmp(&prev.spk, &in->spk, sizeof(in->spk))))
            return P_ERR_UTXO_MISMATCH;
    }
    if (!pi->utxo && !pi->witness_utxo) return P_ERR_UTXO;
    if (sighash != 0xffffffffu && sighash > 0xff) return P_ERR_UNSUPPORTED;

    const cand_t *c = NULL;
    wsh = is_p2wsh(&in->spk) || (in->spk.len == 23 && is_wpkh(&in->spk) && wsh_redeem);
    if (!wsh && in->spk.len == 23 && is_wpkh(&in->spk) && rs && !wpkh_redeem) ws = rs, wsh = 1;
    if (is_wpkh(&in->spk) && (in->spk.len == 22 || wpkh_redeem) && bip32.found && !signed_by_cand) {
        c = &bip32;
        in->sighash_type = sighash == 0xffffffffu ? 0x01 : (uint8_t)sighash;
    } else if (((wsh && ws && ws->value_len <= PLAN_MAX_WSCRIPT) || is_p2pkh(&in->spk)) && bip32.found &&
               !signed_by_cand) {
        c = &bip32;
        in->sighash_type = sighash == 0xffffffffu ? 0x01 : (uint8_t)sighash;
    } else if (is_p2tr(&in->spk) && tap.found && !has_merkle && !has_tapsig) {
        c = &tap;
        in->sighash_type = sighash == 0xffffffffu ? 0x00 : (uint8_t)sighash;
    }
    for (size_t i = 0; c && !finalized && i < pi->unknowns.num_items; i++) {
        const struct wally_map_item *e = &pi->unknowns.items[i];
        const uint8_t *own = c == &tap ? in->spk.bytes + 2 : bip32.pubkey;
        const size_t own_len = c == &tap ? 32 : 33;
        if (e->key_len == sizeof(exfil_key) + 1 + own_len && !memcmp(e->key, exfil_key, sizeof(exfil_key)) &&
            e->key[sizeof(exfil_key)] == 2 && !memcmp(e->key + sizeof(exfil_key) + 1, own, own_len))
            return P_ERR_DUPLICATE;
    }
    if (c && !finalized) {
        in->key.depth = c->depth;
        in->key.fingerprint = fp;
        memcpy(in->key.path, c->path, sizeof(c->path));
        if (ws && wsh) {
            plan.wscripts[idx].len = (uint16_t)ws->value_len;
            memcpy(plan.wscripts[idx].bytes, ws->value, ws->value_len);
        }
    } else {
        in->sighash_type = 0;
    }
    return P_OK;
}

static void parse_output(const struct wally_psbt_output *po, unsigned int idx, uint32_t fp) {
    plan_output_t *o = &plan.outputs[idx];
    cand_t bip32 = {0}, tap = {0};
    bip32_cand(&po->keypaths, fp, &bip32);
    tap_cand(&po->taproot_leaf_paths, &po->taproot_leaf_hashes, fp, &tap);
    const cand_t *c = (is_wpkh(&o->spk) || is_p2wsh(&o->spk) || is_p2pkh(&o->spk)) && bip32.found ? &bip32
                      : is_p2tr(&o->spk) && tap.found && !po->taproot_tree.num_items                 ? &tap
                                                                                                     : NULL;
    if (c) {
        o->key.depth = c->depth;
        o->key.fingerprint = fp;
        memcpy(o->key.path, c->path, sizeof(c->path));
    }
}

static int fill(const struct wally_psbt *p, uint32_t fp) {
    const struct wally_tx *tx = p->tx;
    int rc;
    if (p->version != 0) return P_ERR_UNSUPPORTED;
    /* No inputs: the C cannot tell that from a segwit marker and rejects it, so this does too */
    if (!tx || tx->num_inputs == 0 || tx->num_outputs == 0) return P_ERR_TX;
    if (tx->num_inputs > PLAN_MAX_INPUTS || tx->num_outputs > PLAN_MAX_OUTPUTS) return P_ERR_LIMIT;
    plan.tx_version = (int32_t)tx->version;
    plan.locktime = tx->locktime;
    plan.n_inputs = (uint8_t)tx->num_inputs;
    plan.n_outputs = (uint8_t)tx->num_outputs;
    for (size_t i = 0; i < tx->num_inputs; i++) {
        if (tx->inputs[i].script_len) return P_ERR_TX;
        memcpy(plan.inputs[i].prev_txid, tx->inputs[i].txhash, 32);
        plan.inputs[i].prev_vout = tx->inputs[i].index;
        plan.inputs[i].sequence = tx->inputs[i].sequence;
    }
    for (size_t i = 0; i < tx->num_outputs; i++) {
        plan.outputs[i].amount = tx->outputs[i].satoshi;
        if (!set_script(&plan.outputs[i].spk, tx->outputs[i].script, tx->outputs[i].script_len))
            return P_ERR_UNSUPPORTED;
    }
    for (size_t i = 0; i < tx->num_inputs; i++)
        if ((rc = parse_input(&p->inputs[i], (unsigned int)i, fp))) return rc;
    for (size_t i = 0; i < tx->num_outputs; i++) parse_output(&p->outputs[i], (unsigned int)i, fp);
    return P_OK;
}

unsigned char *EXPORT(parser_input)(void) {
    return in_buf;
}
unsigned int EXPORT(parser_input_cap)(void) {
    return PSBT_MAX;
}
plan_t *EXPORT(parser_plan)(void) {
    return &plan;
}

/* libwally reports every malformed PSBT as WALLY_EINVAL, so they all come back as P_ERR_FORMAT */
int EXPORT(parser_parse)(unsigned int len, unsigned int fp) {
    struct wally_psbt *p = NULL;
    int rc;
    memset(&plan, 0, sizeof(plan));
    if (len > PSBT_MAX) return P_ERR_LIMIT;
    if (len < 5 || memcmp(in_buf, "psbt\xff", 5)) return P_ERR_MAGIC;
    /* Without COMPLETE, libwally ignores bytes after the last output map; the C rejects them */
    if (wally_psbt_from_bytes(in_buf, len, WALLY_PSBT_PARSE_FLAG_COMPLETE, &p)) return P_ERR_FORMAT;
    rc = fill(p, fp);
    wally_psbt_free(p);
    if (rc) {
        memset(&plan, 0, sizeof(plan));
        return rc;
    }
    plan.magic = PLAN_MAGIC;
    plan.version = PLAN_VERSION;
    return P_OK;
}

void secp256k1_default_illegal_callback_fn(const char *s, void *d) {
    (void)s, (void)d;
    __builtin_trap();
}
void secp256k1_default_error_callback_fn(const char *s, void *d) {
    (void)s, (void)d;
    __builtin_trap();
}
