import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ActionPlanPreview } from './ActionPlanPreview.jsx';
import { resetOutcomeMessage } from '../lib/actionPlans.js';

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
