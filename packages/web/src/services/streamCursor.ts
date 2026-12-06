// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// Resuming a scan's live stream where the dashboard left it (the coordinator side is
// packages/edge/src/coordinator/runStreams.ts). The coordinator numbers every message of a run
// (seq, from 1) within a stream epoch (a new one whenever it lost its buffer: a restart) and keeps
// recent ones. The dashboard remembers the last message it took and opens every (re)connection
// with that cursor; the coordinator replays what came after it, and the dashboard drops anything
// it already took, as a replay may overlap the live stream.

/** Where the dashboard is in a run's stream: nothing taken yet when epoch is null. */
export interface StreamCursor {
    epoch: string | null;
    seq: number;
}

const EPOCH_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export function newStreamCursor(): StreamCursor {
    return { epoch: null, seq: 0 };
}

/**
 * Whether a message of the stream is new to the dashboard, recording it if so. A message without a
 * (valid) position is from a coordinator that predates sequencing, and is always taken. A message
 * of another epoch starts the count over: the coordinator lost its buffer, and its numbering
 * restarted.
 */
export function admitMessage(cursor: StreamCursor, msg: unknown): boolean {
    if (!msg || typeof msg !== 'object') return true;
    const { seq, epoch } = msg as { seq?: unknown; epoch?: unknown };
    if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) return true;
    if (typeof epoch !== 'string' || !EPOCH_PATTERN.test(epoch)) return true;
    if (epoch === cursor.epoch && seq <= cursor.seq) return false;
    cursor.epoch = epoch;
    cursor.seq = seq;
    return true;
}

/** The stream URL's query with the cursor added (none until something was taken). */
export function withStreamCursor(query: string, cursor: StreamCursor): string {
    if (cursor.epoch === null) return query;
    const params = new URLSearchParams(query.startsWith('?') ? query.slice(1) : query);
    params.set('after', String(cursor.seq));
    params.set('epoch', cursor.epoch);
    return `?${params.toString()}`;
}
