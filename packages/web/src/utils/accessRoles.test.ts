/*
 * Copyright (c) 2026 Swazz Authors
 * This file is part of Swazz
 * Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
 * See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { KNOWN_ROLES, ROLE_CHOICES, denyPatternError, isKnownRole, parseDenyLines } from './accessRoles';

describe('accessRoles', () => {
    it('lists exactly the roles the engine ranks', () => {
        const goSrc = readFileSync(resolve(__dirname, '../../../container/internal/privilege/privilege.go'), 'utf8');
        const body = goSrc.match(/func KnownRoles\(\) \[\]string \{\s*return \[\]string\{([\s\S]*?)\}\s*\}/);
        expect(body, 'KnownRoles() not found in privilege.go').not.toBeNull();
        const goRoles = [...body![1].matchAll(/"([^"]+)"/g)].map(m => m[1]);
        expect([...KNOWN_ROLES]).toEqual(goRoles);
    });

    it('offers only known roles in the form', () => {
        for (const r of ROLE_CHOICES) expect(isKnownRole(r)).toBe(true);
        expect(isKnownRole(' Admin ')).toBe(true);
        expect(isKnownRole('wizard')).toBe(false);
    });

    it('accepts the patterns the engine accepts', () => {
        for (const ok of ['/admin/**', 'DELETE /users/*', 'get /admin/users', '/users/{id}/roles', '/**']) {
            expect(denyPatternError(ok), ok).toBeNull();
        }
    });

    it('rejects the patterns the engine rejects', () => {
        for (const bad of ['', 'admin/users', 'GE7 /admin', 'GET /a /b', '/a/**/b', '/a/**x', '/[a']) {
            expect(denyPatternError(bad), bad).not.toBeNull();
        }
    });

    it('splits textarea lines', () => {
        expect(parseDenyLines(' /admin/**\n\nDELETE /users/* \n')).toEqual(['/admin/**', 'DELETE /users/*']);
    });
});
