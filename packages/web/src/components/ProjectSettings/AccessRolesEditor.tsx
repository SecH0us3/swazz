/*
 * Copyright (c) 2026 Swazz Authors
 * This file is part of Swazz
 * Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
 * See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details
 */

import React, { useEffect, useState } from 'react';
import { ROLE_CHOICES, denyPatternError, parseDenyLines } from '../../utils/accessRoles.js';
import { docsUrl } from '../../utils/docsLinks.js';

interface AccessRolesEditorProps {
    primaryRole: string;
    identityRole: string;
    identityDeny: string[];
    onPrimaryRoleChange: (role: string) => void;
    onIdentityChange: (patch: { role?: string; deny?: string[] }) => void;
}

/**
 * The BFLA part of the access-control settings: the roles of the main credentials and of User B,
 * and the functions User B must not reach.
 */
export const AccessRolesEditor: React.FC<AccessRolesEditorProps> = ({
    primaryRole, identityRole, identityDeny, onPrimaryRoleChange, onIdentityChange,
}) => {
    const [denyText, setDenyText] = useState(identityDeny.join('\n'));

    // A config loaded or imported elsewhere replaces what is being edited here.
    useEffect(() => {
        if (parseDenyLines(denyText).join('\n') !== identityDeny.join('\n')) {
            setDenyText(identityDeny.join('\n'));
        }
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [identityDeny.join('\n')]);

    const errors = parseDenyLines(denyText)
        .map(line => ({ line, error: denyPatternError(line) }))
        .filter((e): e is { line: string; error: string } => e.error !== null);

    return (
        <div className="bola-identity-card" data-testid="access-roles-editor">
            <div className="bola-identity-badge">Function-level access (BFLA)</div>
            <div className="access-roles-hint">
                Give each identity a role. When a lower role gets a 2xx from an admin function, or from a
                function listed below, swazz reports <code>swazz/bfla</code>.{' '}
                <a href={docsUrl('usage', 'bfla')} target="_blank" rel="noreferrer">How it works</a>
            </div>
            <div className="access-roles-grid">
                <label className="access-roles-label" htmlFor="primary-role">Main credentials role</label>
                <select
                    id="primary-role"
                    className="access-roles-select"
                    value={primaryRole}
                    onChange={e => onPrimaryRoleChange(e.target.value)}
                >
                    <option value="">Most privileged (default)</option>
                    {ROLE_CHOICES.map(r => <option key={r} value={r}>{r}</option>)}
                </select>
                <label className="access-roles-label" htmlFor="identity-role">User B role</label>
                <select
                    id="identity-role"
                    className="access-roles-select"
                    value={identityRole}
                    onChange={e => onIdentityChange({ role: e.target.value || undefined })}
                >
                    <option value="">Not set (BOLA only)</option>
                    {ROLE_CHOICES.map(r => <option key={r} value={r}>{r}</option>)}
                </select>
            </div>
            <label className="bola-sub-title" htmlFor="identity-deny">User B must not call (one per line)</label>
            <textarea
                id="identity-deny"
                className="access-roles-deny"
                rows={4}
                spellCheck={false}
                placeholder={'/admin/**\nDELETE /users/*\nPUT /users/{id}/roles'}
                value={denyText}
                onChange={e => {
                    setDenyText(e.target.value);
                    const lines = parseDenyLines(e.target.value);
                    onIdentityChange({ deny: lines.length ? lines : undefined });
                }}
            />
            {errors.length > 0 && (
                <ul className="access-roles-errors" role="alert">
                    {errors.map(({ line, error }) => <li key={line}><code>{line}</code>: {error}</li>)}
                </ul>
            )}
        </div>
    );
};
