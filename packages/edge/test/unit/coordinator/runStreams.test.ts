// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect, vi } from 'vitest';
import {
  RunStreams,
  parseStreamCursor,
  MAX_MESSAGES_PER_RUN,
  MAX_BYTES_PER_RUN,
  MAX_TOTAL_BYTES,
  MAX_RUNS,
  ENDED_RETENTION_MS,
  ENTRY_OVERHEAD_BYTES,
  memoryCost,
} from '../../../src/coordinator/runStreams';

const socket = () => ({ send: vi.fn() }) as any;
const messages = (ws: any) => ws.send.mock.calls.map((c: any[]) => JSON.parse(c[0]));
const result = (id: string) => ({ type: 'result', data: { id } });
const ids = (ws: any) => messages(ws).filter((m: any) => m.type === 'result').map((m: any) => m.data.id);
const greeting = (ws: any) => messages(ws).find((m: any) => m.type === 'stream');
const cursorOf = (ws: any) => {
  const last = messages(ws).filter((m: any) => typeof m.seq === 'number').pop();
  return { epoch: last.epoch, after: last.seq };
};

describe('RunStreams', () => {
  it('replays what was published before the dashboard connected, in order (the lost first results)', () => {
    const streams = new RunStreams();
    // The runner's first results arrive while the dashboard's socket is still being upgraded.
    streams.publish('run', result('welcome'), undefined);
    streams.publish('run', result('users'), new Set());

    const ws = socket();
    expect(streams.replay('run', ws, null)).toBe(true);

    expect(greeting(ws)).toMatchObject({ type: 'stream', gap: false });
    expect(ids(ws)).toEqual(['welcome', 'users']);
    expect(messages(ws).slice(1).map((m: any) => m.seq)).toEqual([1, 2]);
  });

  it('numbers live messages within one epoch and sends them to every socket of the run', () => {
    const streams = new RunStreams();
    const a = socket();
    const b = socket();
    streams.publish('run', result('1'), [a, b]);
    streams.publish('run', result('2'), [a, b]);
    const [m1, m2] = messages(a);
    expect([m1.seq, m2.seq]).toEqual([1, 2]);
    expect(m1.epoch).toMatch(/^[0-9a-f]{16}$/);
    expect(m2.epoch).toBe(m1.epoch);
    expect(messages(b)).toEqual(messages(a));
  });

  it('resumes a reconnecting dashboard after its cursor, without what it already has', () => {
    const streams = new RunStreams();
    const first = socket();
    streams.publish('run', result('a'), [first]);
    streams.publish('run', result('b'), [first]);
    const cursor = cursorOf(first);
    // The connection drops; these are published while the dashboard reconnects.
    streams.publish('run', result('c'), []);
    streams.publish('run', { type: 'complete', data: { totalRequests: 3 } }, []);
    streams.ended('run');

    const second = socket();
    streams.replay('run', second, cursor);
    expect(greeting(second)).toMatchObject({ gap: false });
    expect(messages(second).slice(1).map((m: any) => m.type)).toEqual(['result', 'complete']);
    expect(ids(second)).toEqual(['c']);
  });

  it('keeps only the latest progress message, replayed in its place', () => {
    const streams = new RunStreams();
    streams.publish('run', result('a'), []);
    streams.publish('run', { type: 'progress', data: { totalRequests: 1 } }, [], 'latest');
    streams.publish('run', result('b'), []);
    streams.publish('run', { type: 'progress', data: { totalRequests: 2 } }, [], 'latest');
    const ws = socket();
    streams.replay('run', ws, null);
    expect(messages(ws).slice(1).map((m: any) => [m.type, m.seq])).toEqual([
      ['result', 1],
      ['result', 3],
      ['progress', 4],
    ]);
  });

  it('does not keep messages published with retention none, nor number non-objects', () => {
    const streams = new RunStreams();
    const live = socket();
    streams.publish('run', { type: 'progress' }, [live], 'none');
    streams.publish('run', 'raw', [live]);
    streams.publish('run', undefined, [live]);
    expect(live.send.mock.calls.map((c: any[]) => c[0])).toEqual([expect.stringContaining('"seq":1'), '"raw"']);
    const ws = socket();
    streams.replay('run', ws, null);
    expect(messages(ws)).toHaveLength(1);
  });

  it('says there is a gap when messages after the cursor were dropped to stay within bounds', () => {
    const streams = new RunStreams();
    const first = socket();
    streams.publish('run', result('0'), [first]);
    const cursor = cursorOf(first);
    for (let i = 1; i <= MAX_MESSAGES_PER_RUN + 10; i++) streams.publish('run', result(String(i)), []);

    const ws = socket();
    streams.replay('run', ws, cursor);
    expect(greeting(ws)).toMatchObject({ gap: true });
    const replayed = ids(ws);
    expect(replayed).toHaveLength(MAX_MESSAGES_PER_RUN);
    expect(replayed[replayed.length - 1]).toBe(String(MAX_MESSAGES_PER_RUN + 10));

    // A cursor at or past everything dropped has no gap.
    const recent = socket();
    streams.replay('run', recent, { epoch: cursor.epoch, after: MAX_MESSAGES_PER_RUN + 5 });
    expect(greeting(recent)).toMatchObject({ gap: false });
    expect(ids(recent)).toHaveLength(6);
  });

  it('bounds a run by bytes as well as by count', () => {
    const streams = new RunStreams();
    const big = 'x'.repeat(64 * 1024);
    for (let i = 0; i < 200; i++) streams.publish('run', { type: 'result', data: { id: String(i), big } }, []);
    expect(streams.size.bytes).toBeLessThanOrEqual(MAX_BYTES_PER_RUN);
    const ws = socket();
    streams.replay('run', ws, null);
    // A first connection after the oldest were dropped did miss them.
    expect(greeting(ws)).toMatchObject({ gap: true });
    // It gets what is kept; the newest is always among it.
    expect(ids(ws).pop()).toBe('199');
  });

  it('counts non-ASCII text at two bytes per character, so the caps hold for it too', () => {
    expect(memoryCost('abc')).toBe(3 + ENTRY_OVERHEAD_BYTES);
    expect(memoryCost('aé')).toBe(4 + ENTRY_OVERHEAD_BYTES);
    expect(memoryCost('😀')).toBe(4 + ENTRY_OVERHEAD_BYTES);

    const streams = new RunStreams();
    // Cyrillic and emoji response previews, close to the per-run cap in characters.
    const wide = 'ж😀'.repeat(16 * 1024);
    for (let i = 0; i < 64; i++) streams.publish('run', { type: 'result', data: { id: String(i), wide } }, []);
    expect(streams.size.bytes).toBeLessThanOrEqual(MAX_BYTES_PER_RUN);
    // Counted as UTF-16, fewer of them fit than the same number of ASCII characters would.
    const ws = socket();
    streams.replay('run', ws, null);
    const kept = ids(ws);
    expect(kept.pop()).toBe('63');
    const keptCost = messages(ws).slice(1).reduce((sum: number, m: any) => sum + memoryCost(JSON.stringify(m)), 0);
    expect(keptCost).toBeLessThanOrEqual(MAX_BYTES_PER_RUN);
    expect(kept.length + 1).toBeLessThan(Math.floor(MAX_BYTES_PER_RUN / (wide.length + ENTRY_OVERHEAD_BYTES)));
    expect(greeting(ws)).toMatchObject({ gap: true });
  });

  it('puts the stream position last, over any seq or epoch of the runner\'s own', () => {
    const streams = new RunStreams();
    const live = socket();
    streams.publish('run', { type: 'result', data: { id: 'a' }, seq: 999, epoch: 'forged' }, [live]);
    streams.publish('run', {}, [live]);
    const [first, second] = messages(live);
    expect(first.seq).toBe(1);
    expect(first.epoch).toMatch(/^[0-9a-f]{16}$/);
    expect(second).toEqual({ seq: 2, epoch: first.epoch });
  });

  it('sends a message that does not serialize to an object as it is, unnumbered', () => {
    const streams = new RunStreams();
    const live = socket();
    streams.publish('run', { toJSON: () => 'text' } as any, [live]);
    expect(live.send.mock.calls.map((c: any[]) => c[0])).toEqual(['"text"']);
  });

  it('logs dropping a running run for lack of room once', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    let now = 0;
    const streams = new RunStreams(() => ++now);
    for (let i = 0; i < MAX_RUNS + 3; i++) streams.publish(`run-${i}`, result('x'), []);
    expect(streams.size.runs).toBe(MAX_RUNS);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0][0]).toContain('run-0');
    warn.mockRestore();
  });

  it('frees ended runs on an explicit sweep (the watchdog pass), without a new publish', () => {
    let now = 1_000;
    const streams = new RunStreams(() => now);
    streams.publish('run', result('a'), []);
    streams.ended('run');
    now += ENDED_RETENTION_MS + 1;
    expect(streams.size.runs).toBe(1);
    streams.sweep();
    expect(streams.size).toEqual({ runs: 0, bytes: 0 });
  });

  it('starts over on another epoch and says results may be missing (a restarted coordinator)', () => {
    const streams = new RunStreams();
    streams.publish('run', result('new'), []);
    const ws = socket();
    streams.replay('run', ws, { epoch: 'oldepoch', after: 40 });
    expect(greeting(ws)).toMatchObject({ gap: true });
    expect(ids(ws)).toEqual(['new']);
  });

  it('reports an unknown run as such, with a gap only if the dashboard had taken something', () => {
    const streams = new RunStreams();
    const fresh = socket();
    expect(streams.replay('nothing-yet', fresh, null)).toBe(false);
    expect(messages(fresh)).toEqual([{ type: 'stream', gap: false }]);
    const resuming = socket();
    expect(streams.replay('lost', resuming, { epoch: 'e1', after: 3 })).toBe(false);
    expect(messages(resuming)).toEqual([{ type: 'stream', gap: true }]);
  });

  it('forgets an ended run after the retention period', () => {
    let now = 1_000;
    const streams = new RunStreams(() => now);
    streams.publish('run', result('a'), []);
    streams.ended('run');
    expect(streams.hasEnded('run')).toBe(true);
    now += ENDED_RETENTION_MS - 1;
    expect(streams.replay('run', socket(), null)).toBe(true);
    now += 2;
    expect(streams.replay('run', socket(), null)).toBe(false);
    expect(streams.size).toEqual({ runs: 0, bytes: 0 });
  });

  it('keeps at most MAX_RUNS runs, forgetting ended ones before running ones', () => {
    let now = 0;
    const streams = new RunStreams(() => ++now);
    streams.publish('ended', result('x'), []);
    streams.ended('ended');
    for (let i = 0; i < MAX_RUNS; i++) streams.publish(`run-${i}`, result('x'), []);
    expect(streams.size.runs).toBe(MAX_RUNS);
    expect(streams.replay('ended', socket(), null)).toBe(false);
    expect(streams.replay('run-0', socket(), null)).toBe(true);
    // Another one evicts the least recently used running run (run-1; run-0 was just replayed).
    streams.publish('run-new', result('x'), []);
    expect(streams.replay('run-1', socket(), null)).toBe(false);
    expect(streams.replay('run-0', socket(), null)).toBe(true);
  });

  it('keeps the total within MAX_TOTAL_BYTES, taking from ended runs first', () => {
    const streams = new RunStreams();
    const big = 'x'.repeat(512 * 1024);
    // Each run keeps at least half its cap of these, so this many overflow the total.
    const runs = Math.ceil(MAX_TOTAL_BYTES / (MAX_BYTES_PER_RUN / 2)) + 2;
    streams.publish('old', { type: 'result', data: { big } }, []);
    streams.ended('old');
    for (let r = 0; r < runs; r++) {
      for (let i = 0; i < 8; i++) streams.publish(`run-${r}`, { type: 'result', data: { id: String(i), big } }, []);
    }
    expect(streams.size.bytes).toBeLessThanOrEqual(MAX_TOTAL_BYTES);
    expect(streams.replay('old', socket(), null)).toBe(false);
    // The run being published keeps its newest message.
    const last = socket();
    streams.replay(`run-${runs - 1}`, last, null);
    expect(ids(last).pop()).toBe('7');
  });

  it('survives a socket that throws', () => {
    const streams = new RunStreams();
    const broken = { send: vi.fn(() => { throw new Error('closed'); }) } as any;
    const ok = socket();
    expect(() => streams.publish('run', result('a'), [broken, ok])).not.toThrow();
    expect(ids(ok)).toEqual(['a']);
    expect(() => streams.replay('run', broken, null)).not.toThrow();
  });
});

describe('parseStreamCursor', () => {
  const parse = (q: string) => parseStreamCursor(new URL(`http://do/connect-client?runId=r${q}`));

  it('reads a valid cursor', () => {
    expect(parse('&after=12&epoch=ab12cd')).toEqual({ epoch: 'ab12cd', after: 12 });
    expect(parse('&after=0&epoch=e')).toEqual({ epoch: 'e', after: 0 });
  });

  it('ignores a missing or malformed one (the dashboard then gets everything kept)', () => {
    expect(parse('')).toBeNull();
    expect(parse('&after=12')).toBeNull();
    expect(parse('&epoch=ab')).toBeNull();
    expect(parse('&after=-1&epoch=ab')).toBeNull();
    expect(parse('&after=1.5&epoch=ab')).toBeNull();
    expect(parse('&after=1e3&epoch=ab')).toBeNull();
    expect(parse('&after=9999999999999999&epoch=ab')).toBeNull();
    expect(parse('&after=1&epoch=a%20b')).toBeNull();
    expect(parse(`&after=1&epoch=${'a'.repeat(65)}`)).toBeNull();
  });
});
