import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { request } from '../api.js';
import { VpnAccess } from './VpnAccess.jsx';

vi.mock('../api.js', () => ({ request: vi.fn() }));

const observed = {
  attempt_id: 23, controller_state: 'blocked_session_active', observation_id: 'a'.repeat(32),
  state: 'vpn_blocked_session_unverified', available_operations: ['continue', 'restore'],
  asset_name: 'test-vm', account: 'vpn-user', server: 'lab', certificate_serial: '101',
  certificate_fingerprint: 'b'.repeat(64), detail: 'Сессия ещё активна.',
};

beforeEach(() => request.mockReset());

it('shows the pinned account and sends restore only after an explicit confirmation', async () => {
  const onUpdated = vi.fn();
  const restored = { state: 'vpn_access_restored', available_operations: [], detail: 'VPN-доступ восстановлен.' };
  request.mockResolvedValueOnce(observed).mockResolvedValueOnce(restored);
  render(<VpnAccess incidentId={7} attemptId={23} onUpdated={onUpdated} />);

  expect(screen.queryByRole('button', { name: 'Восстановить VPN-доступ' })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Проверить состояние VPN' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Восстановить VPN-доступ' }));
  expect(screen.getByText('vpn-user')).toBeTruthy();
  expect(screen.getByText('101')).toBeTruthy();
  expect(request).toHaveBeenCalledTimes(1);

  fireEvent.click(screen.getByRole('button', { name: 'Подтвердить восстановление VPN' }));
  await waitFor(() => expect(onUpdated).toHaveBeenCalledWith(7, restored));
  expect(request.mock.calls).toEqual([
    ['/incidents/7/vpn/23/status', { method: 'POST' }],
    ['/incidents/7/vpn/23/restore', { method: 'POST', body: JSON.stringify({ observation_id: observed.observation_id }) }],
  ]);
  expect(screen.queryByRole('button', { name: 'Восстановить VPN-доступ' })).toBeNull();
});

it('withdraws the confirmation if the server rejects an outdated observation', async () => {
  request.mockResolvedValueOnce(observed).mockRejectedValueOnce(new Error('Проверьте состояние VPN заново.'));
  render(<VpnAccess incidentId={7} attemptId={23} onUpdated={vi.fn()} />);
  fireEvent.click(screen.getByRole('button', { name: 'Проверить состояние VPN' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Продолжить отключение VPN' }));
  fireEvent.click(screen.getByRole('button', { name: 'Подтвердить отключение VPN' }));

  expect((await screen.findByRole('alert')).textContent).toContain('Проверьте состояние VPN заново.');
  expect(screen.queryByRole('button', { name: 'Подтвердить отключение VPN' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Продолжить отключение VPN' })).toBeNull();
});
