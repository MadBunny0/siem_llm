import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ActionPlanPreview } from './ActionPlanPreview.jsx';
import { reactionStateLabel, reactionSucceeded, resetOutcomeMessage } from '../lib/actionPlans.js';

const plan = {
  id: 76,
  action: 'block_ip',
  analysis_version: 12,
  target: '192.0.2.18',
  asset_name: 'example-protected-asset',
  agent_name: 'example-agent',
  agent_id: '041',
  requires_confirmation: true,
};

describe('reviewing a saved incident action', () => {
  it('displays the exact route before allowing dispatch of one saved plan', () => {
    const onDispatch = vi.fn();
    render(<ActionPlanPreview plan={plan} version={12} isAdmin onDispatch={onDispatch} />);
    expect(screen.getByText('192.0.2.18')).toBeVisible();
    expect(screen.getByText('example-protected-asset')).toBeVisible();
    expect(screen.getByText('example-agent (ID 041)')).toBeVisible();
    expect(onDispatch).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Подтвердить и отправить' }));
    expect(onDispatch).toHaveBeenCalledExactlyOnceWith({
      path: 'confirm-action',
      body: { plan_id: 76, analysis_version: 12, action: 'block_ip' },
    });
  });
  it('does not send critical actions for analysts, or show a stale plan', () => {
    const onDispatch = vi.fn();
    const { rerender } = render(<ActionPlanPreview plan={plan} version={12} isAdmin={false} onDispatch={onDispatch} />);
    expect(screen.queryByRole('button', { name: 'Подтвердить и отправить' })).not.toBeInTheDocument();
    rerender(<ActionPlanPreview plan={plan} version={13} isAdmin onDispatch={onDispatch} />);
    expect(screen.queryByRole('region', { name: 'Маршрут реагирования' })).not.toBeInTheDocument();
    expect(onDispatch).not.toHaveBeenCalled();
  });
  it('uses the ordinary endpoint for a plan not requiring admin approval', () => {
    const onDispatch = vi.fn();
    render(<ActionPlanPreview plan={{ ...plan, requires_confirmation: false }} version={12} onDispatch={onDispatch} />);
    fireEvent.click(screen.getByRole('button', { name: 'Отправить команду' }));
    expect(onDispatch).toHaveBeenCalledExactlyOnceWith({
      path: 'execute-action',
      body: { plan_id: 76, analysis_version: 12, action: 'block_ip' },
    });
  });
});

it('does not tell the operator that manager acceptance or VPN reset verified an undo', () => {
  const toast = resetOutcomeMessage([
    { action: 'block_ip', state: 'manager_accepted', executed: false },
    { action: 'terminate_vpn', executed: false, reason: 'rollback_not_supported' },
  ]);
  expect(toast).toContain('Откат принят менеджером, исполнение не подтверждено: 1');
  expect(toast).toContain('Откат недоступен: 1. Повторная команда не отправлена');
  expect(toast).not.toContain('Откат подтверждён:');
});

const vpn = {
  profile: 'openvpn-community-v1', server: 'lab-vpn', account: 'fixture-user',
  certificate_serial: '123', certificate_fingerprint: 'a'.repeat(64),
};
const vpnPlan = {...plan, action: 'terminate_vpn', target: vpn.account, agent_id: null, agent_name: null, vpn};

it('shows the pinned server and certificate, then submits only the saved administrator plan', () => {
  const onDispatch = vi.fn();
  const { rerender } = render(<ActionPlanPreview plan={vpnPlan} version={12} isAdmin={false} onDispatch={onDispatch} />);
  expect(screen.queryByRole('button', {name: 'Подтвердить и отправить'})).toBeNull();
  rerender(<ActionPlanPreview plan={vpnPlan} version={12} isAdmin onDispatch={onDispatch} />);
  expect(screen.getByText('lab-vpn')).toBeVisible();
  expect(screen.getByText('123')).toBeVisible();
  expect(screen.getByText('a'.repeat(64))).toBeVisible();
  expect(screen.getByText(/серверный запрет VPN-доступа/)).toBeVisible();
  expect(screen.queryByText('Агент-получатель')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Подтвердить и отправить' }));
  expect(onDispatch).toHaveBeenCalledExactlyOnceWith({
    path: 'confirm-action',
    body: {plan_id: 76, analysis_version: 12, action: 'terminate_vpn'},
  });
});

it.each([
  {...plan, action: 'terminate_vpn'},
  {...vpnPlan, requires_confirmation: false},
  {...vpnPlan, target: 'other-identity'},
  {...vpnPlan, vpn: {...vpn, certificate_serial: ''}},
  {...vpnPlan, vpn: {...vpn, certificate_fingerprint: 'wrong'}},
  {...plan, action: 'disable_account'},
])('never submits historical or incomplete saved plans', candidate => {
  const onDispatch = vi.fn();
  render(<ActionPlanPreview plan={candidate} version={12} isAdmin onDispatch={onDispatch} />);
  expect(screen.queryByRole('button', {name: /Подтвердить и отправить|Отправить команду/})).toBeNull();
  expect(onDispatch).not.toHaveBeenCalled();
});

it('does not present a partial, unknown or legacy manager receipt as VPN success', () => {
  for (const state of ['vpn_session_disconnected','vpn_blocked_no_session']) {
    expect(reactionSucceeded('terminate_vpn', state)).toBe(true);
  }
  for (const state of ['manager_accepted','confirmed','vpn_blocked_session_unverified','vpn_revoke_unknown','not_started']) {
    expect(reactionSucceeded('terminate_vpn', state)).toBe(false);
  }
  expect(reactionStateLabel('vpn_blocked_session_unverified')).toMatch(/заблокирован, разрыв сессии не подтверждён/);
  expect(reactionStateLabel('vpn_revoke_unknown')).toMatch(/разрыв сессии не запускался/);
});
