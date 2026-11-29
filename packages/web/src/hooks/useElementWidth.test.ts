// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect, vi, afterEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';
import { useElementWidth } from './useElementWidth';

function elementWithWidth(width: number): HTMLDivElement {
    const el = document.createElement('div');
    Object.defineProperty(el, 'clientWidth', { configurable: true, get: () => width });
    return el;
}

describe('useElementWidth', () => {
    const original = globalThis.ResizeObserver;
    afterEach(() => {
        globalThis.ResizeObserver = original;
    });

    it('returns the fallback until an element is attached', () => {
        const { result } = renderHook(() => useElementWidth<HTMLDivElement>(600));
        expect(result.current[1]).toBe(600);
    });

    it('measures the element and keeps the fallback for a zero width', () => {
        const { result } = renderHook(() => useElementWidth<HTMLDivElement>(600));
        act(() => result.current[0](elementWithWidth(0)));
        expect(result.current[1]).toBe(600);
        act(() => result.current[0](elementWithWidth(412.6)));
        expect(result.current[1]).toBe(413);
    });

    it('follows resizes and disconnects the observer on unmount', () => {
        let callback: () => void = () => {};
        const disconnect = vi.fn();
        const observe = vi.fn();
        globalThis.ResizeObserver = vi.fn().mockImplementation(function (cb: () => void) {
            callback = cb;
            return { observe, disconnect, unobserve: vi.fn() };
        }) as unknown as typeof ResizeObserver;

        let width = 300;
        const el = document.createElement('div');
        Object.defineProperty(el, 'clientWidth', { configurable: true, get: () => width });

        const { result, unmount } = renderHook(() => useElementWidth<HTMLDivElement>(600));
        act(() => result.current[0](el));
        expect(observe).toHaveBeenCalledWith(el);
        expect(result.current[1]).toBe(300);

        width = 720;
        act(() => callback());
        expect(result.current[1]).toBe(720);

        unmount();
        expect(disconnect).toHaveBeenCalled();
    });
});
