// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect } from 'vitest';
import { newStreamCursor, admitMessage, withStreamCursor } from './streamCursor.js';

const msg = (seq: number, epoch = 'e1') => ({ type: 'result', data: {}, seq, epoch });

describe('stream cursor', () => {
    it('takes messages in order and drops what it already took (a replay overlapping the live stream)', () => {
        const cursor = newStreamCursor();
        expect(admitMessage(cursor, msg(1))).toBe(true);
        expect(admitMessage(cursor, msg(2))).toBe(true);
        expect(admitMessage(cursor, msg(2))).toBe(false);
        expect(admitMessage(cursor, msg(1))).toBe(false);
        expect(admitMessage(cursor, msg(5))).toBe(true);
        expect(cursor).toEqual({ epoch: 'e1', seq: 5 });
    });

    it('starts over on a new epoch (the coordinator restarted its numbering)', () => {
        const cursor = newStreamCursor();
        admitMessage(cursor, msg(40, 'old'));
        expect(admitMessage(cursor, msg(1, 'new'))).toBe(true);
        expect(cursor).toEqual({ epoch: 'new', seq: 1 });
        expect(admitMessage(cursor, msg(1, 'new'))).toBe(false);
    });

    it('always takes unsequenced messages (greetings, older coordinators) without moving', () => {
        const cursor = newStreamCursor();
        admitMessage(cursor, msg(3));
        for (const m of [{ type: 'stream', gap: false }, { type: 'complete', data: {} }, { error: 'x' }, null, 'text',
            { type: 'result', seq: 0, epoch: 'e1' }, { type: 'result', seq: 1.5, epoch: 'e1' }, { type: 'result', seq: 2, epoch: 'bad epoch' }]) {
            expect(admitMessage(cursor, m)).toBe(true);
        }
        expect(cursor).toEqual({ epoch: 'e1', seq: 3 });
    });

    it('adds the cursor to the stream URL only once something was taken, keeping the ticket', () => {
        const cursor = newStreamCursor();
        expect(withStreamCursor('', cursor)).toBe('');
        expect(withStreamCursor('?ticket=abc', cursor)).toBe('?ticket=abc');
        admitMessage(cursor, msg(7, 'ep'));
        expect(withStreamCursor('', cursor)).toBe('?after=7&epoch=ep');
        expect(withStreamCursor('?ticket=a%2Bb', cursor)).toBe('?ticket=a%2Bb&after=7&epoch=ep');
    });
});
