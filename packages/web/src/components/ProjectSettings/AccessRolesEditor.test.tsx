// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

import { render, screen, fireEvent } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';
import { AccessRolesEditor } from './AccessRolesEditor.js';

describe('AccessRolesEditor', () => {
    it('saves roles and deny patterns, and flags patterns the engine would reject', () => {
        const onPrimary = vi.fn();
        const onIdentity = vi.fn();
        render(
            <AccessRolesEditor
                primaryRole=""
                identityRole=""
                identityDeny={[]}
                onPrimaryRoleChange={onPrimary}
                onIdentityChange={onIdentity}
            />,
        );

        fireEvent.change(screen.getByLabelText('Main credentials role'), { target: { value: 'admin' } });
        expect(onPrimary).toHaveBeenCalledWith('admin');

        fireEvent.change(screen.getByLabelText('User B role'), { target: { value: 'user' } });
        expect(onIdentity).toHaveBeenCalledWith({ role: 'user' });

        fireEvent.change(screen.getByLabelText('User B must not call (one per line)'), {
            target: { value: '/admin/**\n\nadmin/users' },
        });
        expect(onIdentity).toHaveBeenLastCalledWith({ deny: ['/admin/**', 'admin/users'] });
        expect(screen.getByRole('alert').textContent).toContain('path must start with /');
    });

    it('clears the role and the deny list when emptied', () => {
        const onIdentity = vi.fn();
        render(
            <AccessRolesEditor
                primaryRole="admin"
                identityRole="user"
                identityDeny={['/admin/**']}
                onPrimaryRoleChange={() => {}}
                onIdentityChange={onIdentity}
            />,
        );
        fireEvent.change(screen.getByLabelText('User B role'), { target: { value: '' } });
        expect(onIdentity).toHaveBeenCalledWith({ role: undefined });
        fireEvent.change(screen.getByLabelText('User B must not call (one per line)'), { target: { value: '' } });
        expect(onIdentity).toHaveBeenLastCalledWith({ deny: undefined });
        expect(screen.queryByRole('alert')).toBeNull();
    });
});
