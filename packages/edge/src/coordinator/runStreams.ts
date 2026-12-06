// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// The dashboard's live stream of a run, sequenced and replayable (the dashboard side is
// packages/web/src/services/streamCursor.ts).
//
// Results are not stored server-side (scan_events keeps only their type), so a message sent while
// no dashboard socket of the run is registered was gone for good: the scan's first results, sent
// before the dashboard's socket was upgraded (seconds under load), and anything sent while the
// dashboard reconnected. Instead, every message of a run gets a number (seq, from 1) within a
// stream epoch, and recent ones are kept in memory:
//  - a connection names the last message its dashboard took (after, epoch); it is sent everything
//    kept after it, then the live stream. With no cursor, everything kept is sent;
//  - the first message on every connection says whether that replay is complete (gap: false) or
//    some messages after the cursor were no longer kept (gap: true), so the dashboard can say so
//    instead of silently missing results;
//  - the dashboard drops a message it already took (same epoch, seq not above its cursor), as a
//    replay and the live stream may overlap.
// Progress heartbeats only matter as the latest one: a run keeps one. A run's messages are kept
// while it runs and for ENDED_RETENTION_MS after it ended, within per-run and overall bounds.
//
// The buffer lives in the coordinator's memory. An epoch is new whenever a run's buffer is
// created, so a dashboard that resumes against a coordinator that lost it (a restart, a deploy)
// starts over on the new numbering and is told of the gap. Non-goals: surviving a restart (the
// messages are not persisted; scan_events and findings are, and the dashboard says results may be
// missing), and replaying more than the bounds below.
//
// Memory: one global coordinator serves every tenant within a 128 MB isolate, so the buffer stays a
// small, fixed share of it. Sizes are counted conservatively (memoryCost): a string with any
// non-ASCII character as two bytes per character (the runtime may store it as UTF-16), plus a fixed
// overhead per kept message. A run's bytes count against both bounds; the run count only bounds the
// per-run bookkeeping, as the bytes are bounded overall.

export const MAX_MESSAGES_PER_RUN = 5_000;
export const MAX_BYTES_PER_RUN = 2 * 1024 * 1024;
export const MAX_TOTAL_BYTES = 16 * 1024 * 1024;
export const MAX_RUNS = 256;
export const ENDED_RETENTION_MS = 10 * 60_000;
// What a kept message costs beyond its text: the entry object and its slot in the array.
export const ENTRY_OVERHEAD_BYTES = 64;

const NON_ASCII = /[^\x00-\x7f]/;

/** The memory a kept message is counted as: never less than what it may take. */
export function memoryCost(text: string): number {
  return (NON_ASCII.test(text) ? 2 * text.length : text.length) + ENTRY_OVERHEAD_BYTES;
}

const EPOCH_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

/** How a message is kept for replay: every one, only the latest of its kind, or not at all. */
export type Retention = 'all' | 'latest' | 'none';

/** Where a dashboard is in a run's stream, as its connection URL says; null if it says nothing (valid). */
export interface StreamCursor {
  epoch: string;
  after: number;
}

interface Entry {
  seq: number;
  text: string;
  cost: number;
}

interface RunStream {
  epoch: string;
  next: number;
  entries: Entry[];
  head: number;
  bytes: number;
  // The highest seq of a kept message that was dropped to stay within bounds.
  evictedThrough: number;
  latest: Entry | null;
  endedAt: number | null;
  touchedAt: number;
}

/** The cursor of a connection URL (?after=&epoch=), or null when it names none or a malformed one. */
export function parseStreamCursor(url: URL): StreamCursor | null {
  const epoch = url.searchParams.get('epoch');
  const afterRaw = url.searchParams.get('after');
  if (epoch === null || afterRaw === null || !EPOCH_PATTERN.test(epoch) || !/^\d{1,15}$/.test(afterRaw)) return null;
  const after = Number(afterRaw);
  return Number.isSafeInteger(after) ? { epoch, after } : null;
}

function newEpoch(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

/**
 * The message as it goes to the dashboard: its JSON with the stream position added at the end, so
 * it wins over any seq or epoch of the runner's own (JSON.parse keeps a repeated key's last value).
 * Null when the message does not serialize to a JSON object.
 */
function sequenced(message: Record<string, unknown>, seq: number, epoch: string): string | null {
  const text = JSON.stringify(message);
  if (typeof text !== 'string' || text[0] !== '{' || text[text.length - 1] !== '}') return null;
  const position = `"seq":${seq},"epoch":"${epoch}"}`;
  return text.length === 2 ? `{${position}` : `${text.slice(0, -1)},${position}`;
}

function trySend(ws: WebSocket, text: string): void {
  try {
    ws.send(text);
  } catch { /* the connection is gone; its dashboard resumes from its cursor */ }
}

export class RunStreams {
  private streams = new Map<string, RunStream>();
  private totalBytes = 0;
  // Running runs dropped for lack of room, logged once per coordinator instance.
  private evictionLogged = false;

  constructor(private now: () => number = Date.now) {}

  /**
   * Numbers a message of the run, keeps it as retention says, and sends it to the run's sockets.
   * A message that is not a JSON object goes out as it is, unnumbered and not kept.
   */
  publish(runId: string, message: unknown, sockets: Iterable<WebSocket> | undefined, retention: Retention = 'all'): void {
    if (message === undefined) return;
    if (!isPlainObject(message)) {
      const text = JSON.stringify(message);
      for (const ws of sockets ?? []) trySend(ws, text);
      return;
    }
    this.sweep();
    const stream = this.streamFor(runId);
    const text = sequenced(message, stream.next, stream.epoch);
    if (text === null) {
      const plain = JSON.stringify(message);
      for (const ws of sockets ?? []) trySend(ws, plain);
      return;
    }
    const seq = stream.next++;
    stream.touchedAt = this.now();
    if (retention === 'all') {
      const cost = memoryCost(text);
      stream.entries.push({ seq, text, cost });
      stream.bytes += cost;
      this.totalBytes += cost;
      this.trim(stream);
      this.enforceTotal(runId);
    } else if (retention === 'latest') {
      this.setLatest(stream, { seq, text, cost: memoryCost(text) });
    }
    for (const ws of sockets ?? []) trySend(ws, text);
  }

  /** The run ended: its messages are kept for ENDED_RETENTION_MS more. */
  ended(runId: string): void {
    const stream = this.streams.get(runId);
    if (stream && stream.endedAt === null) stream.endedAt = this.now();
  }

  /**
   * Greets a new connection and sends it what it missed since its cursor. Returns whether this
   * coordinator has the run's stream at all (if not, the caller tells it how the scan ended).
   */
  replay(runId: string, ws: WebSocket, cursor: StreamCursor | null): boolean {
    this.sweep();
    const stream = this.streams.get(runId);
    if (!stream) {
      // Nothing published since this coordinator started: nothing to replay. A dashboard that
      // took messages of an earlier buffer may have missed some.
      trySend(ws, JSON.stringify({ type: 'stream', gap: cursor !== null && cursor.after > 0 }));
      return false;
    }
    stream.touchedAt = this.now();
    const sameEpoch = cursor !== null && cursor.epoch === stream.epoch;
    const after = sameEpoch ? cursor.after : 0;
    // Another epoch: the numbering restarted, and what came after the cursor in the old one is gone.
    const gap = cursor !== null && cursor.after > 0 && !sameEpoch ? true : after < stream.evictedThrough;
    trySend(ws, JSON.stringify({ type: 'stream', epoch: stream.epoch, gap }));
    const pending: Entry[] = [];
    for (let i = stream.head; i < stream.entries.length; i++) {
      if (stream.entries[i].seq > after) pending.push(stream.entries[i]);
    }
    if (stream.latest && stream.latest.seq > after) pending.push(stream.latest);
    pending.sort((a, b) => a.seq - b.seq);
    for (const entry of pending) trySend(ws, entry.text);
    return true;
  }

  /** Whether the run's stream is kept here and has ended. */
  hasEnded(runId: string): boolean {
    return this.streams.get(runId)?.endedAt != null;
  }

  /** Bytes kept over all runs (for tests and bounds). */
  get size(): { runs: number; bytes: number } {
    return { runs: this.streams.size, bytes: this.totalBytes };
  }

  private streamFor(runId: string): RunStream {
    let stream = this.streams.get(runId);
    if (!stream) {
      stream = { epoch: newEpoch(), next: 1, entries: [], head: 0, bytes: 0, evictedThrough: 0, latest: null, endedAt: null, touchedAt: this.now() };
      this.streams.set(runId, stream);
      while (this.streams.size > MAX_RUNS) {
        const victim = this.victim(runId);
        if (victim === undefined) break;
        if (this.streams.get(victim)?.endedAt === null) this.logEviction(victim);
        this.drop(victim);
      }
    }
    return stream;
  }

  private setLatest(stream: RunStream, entry: Entry): void {
    const previous = stream.latest?.cost ?? 0;
    stream.latest = entry;
    stream.bytes += entry.cost - previous;
    this.totalBytes += entry.cost - previous;
  }

  /** Drops a run's oldest kept messages until it is within the per-run bounds. */
  private trim(stream: RunStream, maxBytes = MAX_BYTES_PER_RUN): void {
    while (stream.entries.length - stream.head > 0 &&
      (stream.entries.length - stream.head > MAX_MESSAGES_PER_RUN || stream.bytes > maxBytes)) {
      this.evictOldest(stream);
    }
    if (stream.head > 1024 && stream.head * 2 > stream.entries.length) {
      stream.entries = stream.entries.slice(stream.head);
      stream.head = 0;
    }
  }

  private evictOldest(stream: RunStream): void {
    const entry = stream.entries[stream.head++];
    stream.bytes -= entry.cost;
    this.totalBytes -= entry.cost;
    stream.evictedThrough = Math.max(stream.evictedThrough, entry.seq);
  }

  /**
   * Keeps the total within MAX_TOTAL_BYTES: ended runs go first, oldest first; then the largest
   * other run gives up its oldest messages (never the run being published, unless it is alone).
   */
  private enforceTotal(publishing: string): void {
    while (this.totalBytes > MAX_TOTAL_BYTES) {
      const ended = [...this.streams.entries()].filter(([id, s]) => s.endedAt !== null && id !== publishing)
        .sort((a, b) => a[1].endedAt! - b[1].endedAt!)[0];
      if (ended) {
        this.drop(ended[0]);
        continue;
      }
      let largest: RunStream | undefined;
      for (const [id, s] of this.streams) {
        if (s.entries.length - s.head === 0) continue;
        if (id === publishing && this.streams.size > 1) continue;
        if (!largest || s.bytes > largest.bytes) largest = s;
      }
      if (!largest) largest = this.streams.get(publishing);
      if (!largest || largest.entries.length - largest.head === 0) break;
      this.evictOldest(largest);
    }
  }

  /** The run to forget when there are too many: an ended one first, else the least recently used. */
  private victim(keep: string): string | undefined {
    let best: [string, RunStream] | undefined;
    for (const entry of this.streams) {
      if (entry[0] === keep) continue;
      if (!best) { best = entry; continue; }
      const [, s] = entry;
      const [, b] = best;
      const sEnded = s.endedAt !== null;
      const bEnded = b.endedAt !== null;
      if (sEnded !== bEnded ? sEnded : s.touchedAt < b.touchedAt) best = entry;
    }
    return best?.[0];
  }

  private logEviction(runId: string): void {
    if (this.evictionLogged) return;
    this.evictionLogged = true;
    console.warn(`[Coordinator] More than ${MAX_RUNS} runs stream at once: the replay buffer of running scan ${runId} was dropped (its dashboards are told results may be missing on their next connection). Logged once per coordinator instance.`);
  }

  private drop(runId: string): void {
    const stream = this.streams.get(runId);
    if (!stream) return;
    this.totalBytes -= stream.bytes;
    this.streams.delete(runId);
  }

  /** Forgets runs that ended more than ENDED_RETENTION_MS ago (also from the watchdog's pass). */
  sweep(): void {
    const now = this.now();
    for (const [runId, stream] of this.streams) {
      if (stream.endedAt !== null && now - stream.endedAt > ENDED_RETENTION_MS) this.drop(runId);
    }
  }
}
