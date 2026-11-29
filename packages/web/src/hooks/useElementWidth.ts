// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { useEffect, useState } from 'react';

/**
 * Track an element's content width so SVG charts can be drawn at 1:1 pixel
 * scale (readable axis text at any width) instead of scaling a fixed viewBox.
 *
 * Returns a callback ref to attach to the element and its current width.
 * Falls back to `fallbackWidth` until measured, or when ResizeObserver is
 * unavailable (e.g. jsdom).
 */
export function useElementWidth<T extends HTMLElement>(fallbackWidth: number): [(node: T | null) => void, number] {
    const [node, setNode] = useState<T | null>(null);
    const [width, setWidth] = useState(fallbackWidth);

    useEffect(() => {
        if (!node) return;
        const measure = () => {
            const w = Math.round(node.clientWidth);
            if (w > 0) setWidth(w);
        };
        measure();
        if (typeof ResizeObserver === 'undefined') return;
        const observer = new ResizeObserver(measure);
        observer.observe(node);
        return () => observer.disconnect();
    }, [node]);

    return [setNode, width];
}
