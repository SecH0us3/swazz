/*
 * Copyright (c) 2026 Swazz Authors
 * This file is part of Swazz
 * Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
 * See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details
 */

/**
 * Roles the engine ranks for the BFLA check, in the order of KnownRoles() in
 * packages/container/internal/privilege/privilege.go (accessRoles.test.ts keeps them equal).
 * The engine validates again when a scan starts; this list only gives early feedback.
 */
export const KNOWN_ROLES = [
    'guest', 'viewer', 'readonly', 'user', 'member', 'customer', 'editor', 'support',
    'manager', 'moderator', 'staff', 'admin', 'administrator', 'owner', 'superadmin', 'superuser', 'root',
] as const;

/** The roles offered in the settings form, lowest privilege first. */
export const ROLE_CHOICES = ['guest', 'user', 'editor', 'manager', 'admin', 'owner'] as const;

export function isKnownRole(role: string): boolean {
    return (KNOWN_ROLES as readonly string[]).includes(role.trim().toLowerCase());
}

/**
 * Returns why a deny pattern is unreadable, or null when the engine will accept it:
 * "[METHOD] /path", where * is one segment and a trailing /** matches any depth.
 */
export function denyPatternError(raw: string): string | null {
    const s = raw.trim();
    if (!s) return 'empty pattern';
    const fields = s.split(/\s+/);
    if (fields.length > 2) return 'expected "[METHOD] /path"';
    const path = fields.length === 2 ? fields[1] : fields[0];
    if (fields.length === 2 && !/^[A-Za-z]+$/.test(fields[0])) return `"${fields[0]}" is not an HTTP method`;
    if (!path.startsWith('/')) return 'path must start with /';
    const withoutTail = path.endsWith('/**') ? path.slice(0, -3) : path;
    if (withoutTail.includes('**')) return '** is only allowed as the last segment';
    if ((withoutTail.match(/\[/g) || []).length !== (withoutTail.match(/\]/g) || []).length) return 'unbalanced [ ]';
    return null;
}

/** Splits a textarea's lines into deny patterns, dropping blank lines. */
export function parseDenyLines(text: string): string[] {
    return text.split('\n').map(l => l.trim()).filter(Boolean);
}
