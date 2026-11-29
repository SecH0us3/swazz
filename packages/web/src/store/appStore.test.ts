// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { describe, it, expect } from 'vitest';
import { selectProjectPatch } from './appStore.js';

describe('selectProjectPatch', () => {
    it('clears the previous project\'s run, inspector and compare state', () => {
        const patch = selectProjectPatch({ id: 'p2', name: 'Two', description: '' });
        expect(patch.activeProject?.id).toBe('p2');
        expect(patch).toMatchObject({
            loadedRunId: null,
            liveRunId: null,
            stats: null,
            historyStats: null,
            selectedResult: null,
            heatmapFilter: null,
            compareRunIdA: null,
            compareRunIdB: null,
        });
    });
});
