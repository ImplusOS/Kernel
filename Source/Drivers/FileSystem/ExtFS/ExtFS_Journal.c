#include "ExtFS.h"

/*
 * JBD2 journal recovery (the job of fs/jbd2/recovery.c), run at mount when
 * the volume says it needs it. The journal is an inode (s_journal_inum);
 * its first block is the journal superblock, the rest a circular log of
 * transactions: descriptor blocks (each followed by the data blocks its
 * tags name), revoke blocks, and a commit block closing the transaction.
 * Everything in it is big-endian.
 *
 * Three passes over the log from s_start: find the last committed
 * transaction, collect the revoke records, then write every logged block
 * of the committed transactions home unless a revoke at the same or a
 * later transaction cancels it. The journal is then marked empty.
 *
 * Checksums inside the log (csum v2/v3) are not verified: without
 * async_commit a commit block is only written after the blocks it covers
 * are on disk, so the sequence numbers alone decide what was committed.
 * Fast-commit journals are not replayed (their records need ext4 itself).
 */

#define JR_SCAN     0
#define JR_REVOKE   1
#define JR_REPLAY   2

typedef struct {
    uint64_t block;
    uint32_t seq;
    bool     used;
} jr_revoke_t;

typedef struct {
    extfs_volume_t *v;
    extfs_node_t    jnode;
    uint32_t        first;      /* first log block */
    uint32_t        last;       /* one past the last log block */
    uint32_t        start;      /* oldest block still needed */
    uint32_t        sequence;   /* its transaction id */
    uint32_t        end;        /* first transaction id not committed */
    uint32_t        incompat;
    uint32_t        tag_bytes;
    bool            csum_tail;  /* descriptor/revoke blocks end in 4 bytes of checksum */
    bool            is64;
    jr_revoke_t    *revokes;
    uint32_t        revoke_cap;
    uint32_t        revoke_used;
    uint32_t        replayed;
    uint32_t        revoked;
} jr_t;

static inline uint32_t jr_be32(const uint8_t *p)
{
    uint32_t x;
    memcpy(&x, p, 4u);
    return extfs_be32(x);
}

static inline uint16_t jr_be16(const uint8_t *p)
{
    uint16_t x;
    memcpy(&x, p, 2u);
    return extfs_be16(x);
}

static inline void jr_put_be32(uint8_t *p, uint32_t value)
{
    uint32_t x = extfs_be32(value);
    memcpy(p, &x, 4u);
}

/* Transaction ids wrap: a is after b. */
static inline bool tid_gt(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b) > 0;
}

static int jr_read(jr_t *j, uint32_t lblk, uint8_t *buf)
{
    uint64_t pblk;
    uint32_t run;
    bool unwritten;
    int rc = extfs_bmap(j->v, &j->jnode, lblk, &pblk, &run, &unwritten);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (pblk == 0u || unwritten) {
        extfs_logf("%s: journal block %u is not mapped", j->v->name, lblk);
        return EXTFS_EUCLEAN;
    }
    return extfs_read_block(j->v, pblk, buf);
}

static int jr_write(jr_t *j, uint32_t lblk, const uint8_t *buf)
{
    uint64_t pblk;
    uint32_t run;
    bool unwritten;
    int rc = extfs_bmap(j->v, &j->jnode, lblk, &pblk, &run, &unwritten);
    if (rc != EXTFS_OK) {
        return rc;
    }
    if (pblk == 0u || unwritten) {
        return EXTFS_EUCLEAN;
    }
    return extfs_write_blocks_any(j->v, pblk, 1u, buf);
}

static inline uint32_t jr_wrap(const jr_t *j, uint32_t block)
{
    return block >= j->last ? block - (j->last - j->first) : block;
}

/* ---- revoke table: open addressing on the block number ---- */

static uint32_t jr_hash(uint64_t block, uint32_t cap)
{
    uint64_t h = block * 0x9E3779B97F4A7C15ull;
    return (uint32_t)(h >> 32) & (cap - 1u);
}

static jr_revoke_t *jr_revoke_find(jr_t *j, uint64_t block)
{
    if (j->revoke_cap == 0u) {
        return NULL;
    }
    uint32_t i = jr_hash(block, j->revoke_cap);
    while (j->revokes[i].used) {
        if (j->revokes[i].block == block) {
            return &j->revokes[i];
        }
        i = (i + 1u) & (j->revoke_cap - 1u);
    }
    return NULL;
}

static int jr_revoke_add(jr_t *j, uint64_t block, uint32_t seq)
{
    jr_revoke_t *r = jr_revoke_find(j, block);
    if (r != NULL) {
        if (tid_gt(seq, r->seq)) {
            r->seq = seq;
        }
        return EXTFS_OK;
    }
    if ((j->revoke_used + 1u) * 4u > j->revoke_cap * 3u) {
        uint32_t cap = j->revoke_cap != 0u ? j->revoke_cap * 2u : 256u;
        jr_revoke_t *t = (jr_revoke_t *)extfs_plat_malloc(sizeof(jr_revoke_t) * cap);
        if (t == NULL) {
            return EXTFS_ENOMEM;
        }
        memset(t, 0, sizeof(jr_revoke_t) * cap);
        for (uint32_t k = 0; k < j->revoke_cap; ++k) {
            if (j->revokes[k].used) {
                uint32_t i = jr_hash(j->revokes[k].block, cap);
                while (t[i].used) {
                    i = (i + 1u) & (cap - 1u);
                }
                t[i] = j->revokes[k];
            }
        }
        extfs_plat_free(j->revokes);
        j->revokes = t;
        j->revoke_cap = cap;
    }
    uint32_t i = jr_hash(block, j->revoke_cap);
    while (j->revokes[i].used) {
        i = (i + 1u) & (j->revoke_cap - 1u);
    }
    j->revokes[i].block = block;
    j->revokes[i].seq = seq;
    j->revokes[i].used = true;
    j->revoke_used++;
    return EXTFS_OK;
}

static bool jr_is_revoked(jr_t *j, uint64_t block, uint32_t seq)
{
    jr_revoke_t *r = jr_revoke_find(j, block);
    return r != NULL && !tid_gt(seq, r->seq);
}

/* ---- the passes ---- */

static int jr_revoke_block(jr_t *j, const uint8_t *buf, uint32_t seq)
{
    const uint32_t bs = j->v->block_size;
    uint32_t used = jr_be32(buf + 12);
    uint32_t limit = bs - (j->csum_tail ? 4u : 0u);
    uint32_t rsize = j->is64 ? 8u : 4u;
    if (used < 16u || used > limit) {
        extfs_logf("%s: journal: bad revoke block", j->v->name);
        return EXTFS_EUCLEAN;
    }
    for (uint32_t off = 16; off + rsize <= used; off += rsize) {
        uint64_t block = j->is64 ? ((uint64_t)jr_be32(buf + off) << 32) | jr_be32(buf + off + 4)
                                 : jr_be32(buf + off);
        int rc = jr_revoke_add(j, block, seq);
        if (rc != EXTFS_OK) {
            return rc;
        }
    }
    return EXTFS_OK;
}

static int jr_pass(jr_t *j, int pass, uint8_t *buf, uint8_t *data)
{
    extfs_volume_t *v = j->v;
    const uint32_t bs = v->block_size;
    uint32_t next_commit = j->sequence;
    uint32_t next_block = j->start;
    /* No transaction can span more blocks than the log has: a bound
     * against a log that loops on itself. */
    uint64_t budget = (uint64_t)(j->last - j->first) * 4u + 16u;

    for (;;) {
        if (pass != JR_SCAN && !tid_gt(j->end, next_commit)) {
            break;
        }
        if (budget-- == 0u) {
            extfs_logf("%s: journal: log does not end", v->name);
            return EXTFS_EUCLEAN;
        }
        uint32_t this_block = next_block;
        int rc = jr_read(j, this_block, buf);
        if (rc != EXTFS_OK) {
            return rc;
        }
        next_block = jr_wrap(j, next_block + 1u);
        if (jr_be32(buf) != JBD2_MAGIC || jr_be32(buf + 8) != next_commit) {
            break;
        }
        uint32_t type = jr_be32(buf + 4);
        if (type == JBD2_DESCRIPTOR_BLOCK) {
            uint32_t limit = bs - (j->csum_tail ? 4u : 0u);
            uint32_t off = sizeof(jbd2_header_t);
            bool last_tag = false;
            while (!last_tag && off + j->tag_bytes <= limit) {
                const uint8_t *tag = buf + off;
                uint32_t flags = (j->incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3)
                                     ? jr_be32(tag + 4)
                                     : jr_be16(tag + 6);
                uint64_t block = jr_be32(tag);
                if (j->is64) {
                    block |= (uint64_t)jr_be32(tag + 8) << 32;
                }
                off += j->tag_bytes;
                if (!(flags & JBD2_FLAG_SAME_UUID)) {
                    off += 16u;
                }
                last_tag = (flags & JBD2_FLAG_LAST_TAG) != 0u;

                uint32_t io_block = next_block;
                next_block = jr_wrap(j, next_block + 1u);
                if (pass != JR_REPLAY) {
                    continue;
                }
                if (jr_is_revoked(j, block, next_commit)) {
                    j->revoked++;
                    continue;
                }
                if (block >= v->blocks_count) {
                    extfs_logf("%s: journal: logged block %llu is outside the volume",
                               v->name, (unsigned long long)block);
                    continue;
                }
                rc = jr_read(j, io_block, data);
                if (rc != EXTFS_OK) {
                    return rc;
                }
                if (flags & JBD2_FLAG_ESCAPE) {
                    jr_put_be32(data, JBD2_MAGIC);
                }
                rc = extfs_write_blocks_any(v, block, 1u, data);
                if (rc != EXTFS_OK) {
                    return rc;
                }
                j->replayed++;
            }
            continue;
        }
        if (type == JBD2_COMMIT_BLOCK) {
            next_commit++;
            continue;
        }
        if (type == JBD2_REVOKE_BLOCK) {
            if (pass == JR_REVOKE) {
                rc = jr_revoke_block(j, buf, next_commit);
                if (rc != EXTFS_OK) {
                    return rc;
                }
            }
            continue;
        }
        break;   /* anything else ends the log */
    }
    if (pass == JR_SCAN) {
        j->end = next_commit;
    } else if (tid_gt(j->end, next_commit)) {
        extfs_logf("%s: journal: pass %d ended early at transaction %u (expected %u)",
                   v->name, pass, next_commit, j->end);
        return EXTFS_EUCLEAN;
    }
    return EXTFS_OK;
}

int extfs_journal_recover(extfs_volume_t *v)
{
    jr_t j;
    memset(&j, 0, sizeof(j));
    j.v = v;
    int rc = extfs_inode_read(v, v->sb.s_journal_inum, &j.jnode);
    if (rc != EXTFS_OK) {
        return rc;
    }
    uint8_t *sbuf = (uint8_t *)extfs_block_alloc(v);
    uint8_t *buf = (uint8_t *)extfs_block_alloc(v);
    uint8_t *data = (uint8_t *)extfs_block_alloc(v);
    if (sbuf == NULL || buf == NULL || data == NULL) {
        rc = EXTFS_ENOMEM;
        goto out;
    }
    rc = jr_read(&j, 0, sbuf);
    if (rc != EXTFS_OK) {
        goto out;
    }
    jbd2_super_t *jsb = (jbd2_super_t *)(void *)sbuf;
    uint32_t jtype = extfs_be32(jsb->s_header.h_blocktype);
    if (extfs_be32(jsb->s_header.h_magic) != JBD2_MAGIC ||
        (jtype != JBD2_SUPERBLOCK_V1 && jtype != JBD2_SUPERBLOCK_V2)) {
        extfs_logf("%s: journal superblock not found", v->name);
        rc = EXTFS_EUCLEAN;
        goto out;
    }
    if (extfs_be32(jsb->s_blocksize) != v->block_size) {
        extfs_logf("%s: journal block size differs from the volume's", v->name);
        rc = EXTFS_EINVAL;
        goto out;
    }
    j.first = extfs_be32(jsb->s_first);
    j.last = extfs_be32(jsb->s_maxlen);
    j.start = extfs_be32(jsb->s_start);
    j.sequence = extfs_be32(jsb->s_sequence);
    if (jtype == JBD2_SUPERBLOCK_V2) {
        j.incompat = extfs_be32(jsb->s_feature_incompat);
    }
    const uint32_t known = JBD2_FEATURE_INCOMPAT_REVOKE | JBD2_FEATURE_INCOMPAT_64BIT |
                           JBD2_FEATURE_INCOMPAT_ASYNC_COMMIT |
                           JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3;
    if (j.incompat & ~known) {
        extfs_logf("%s: journal has features 0x%x this driver cannot replay", v->name,
                   j.incompat & ~known);
        rc = EXTFS_EINVAL;
        goto out;
    }
    uint64_t jblocks = extfs_node_size(v, &j.jnode) >> v->block_log;
    if (j.first == 0u || j.first >= j.last || j.last > jblocks) {
        extfs_logf("%s: journal geometry is inconsistent", v->name);
        rc = EXTFS_EUCLEAN;
        goto out;
    }
    if (j.start == 0u) {
        rc = EXTFS_OK;   /* clean: nothing to replay */
        goto out;
    }
    if (j.start < j.first || j.start >= j.last) {
        extfs_logf("%s: journal start %u outside the log", v->name, j.start);
        rc = EXTFS_EUCLEAN;
        goto out;
    }
    j.is64 = (j.incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0u;
    j.csum_tail = (j.incompat & (JBD2_FEATURE_INCOMPAT_CSUM_V2 |
                                 JBD2_FEATURE_INCOMPAT_CSUM_V3)) != 0u;
    if (j.incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) {
        j.tag_bytes = 16u;
    } else {
        j.tag_bytes = 12u;
        if (j.incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2) {
            j.tag_bytes += 2u;
        }
        if (!j.is64) {
            j.tag_bytes -= 4u;
        }
    }

    rc = jr_pass(&j, JR_SCAN, buf, data);
    if (rc == EXTFS_OK) {
        rc = jr_pass(&j, JR_REVOKE, buf, data);
    }
    if (rc == EXTFS_OK) {
        rc = jr_pass(&j, JR_REPLAY, buf, data);
    }
    if (rc != EXTFS_OK) {
        goto out;
    }
    extfs_logf("%s: journal replayed: transactions %u..%u, %u blocks written, %u revoked",
               v->name, j.sequence, j.end, j.replayed, j.revoked);

    /* Mark the journal empty, as e2fsck does after recovery. */
    jsb->s_sequence = extfs_be32(j.end + 1u);
    jsb->s_start = 0;
    if (j.csum_tail) {
        jsb->s_checksum = 0;
        uint32_t c = extfs_crc32c(~0u, sbuf, sizeof(jbd2_super_t));
        jsb->s_checksum = extfs_be32(c);
    }
    rc = jr_write(&j, 0, sbuf);

out:
    extfs_plat_free(j.revokes);
    extfs_plat_free(sbuf);
    extfs_plat_free(buf);
    extfs_plat_free(data);
    return rc;
}
