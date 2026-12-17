
import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import App from './App.jsx';
import { request } from './api.js';

vi.mock('./api.js', () => ({ request: vi.fn() }));

const summary = { id: 11, title: 'Первый инцидент', status: 'new', severity: 'critical' };
const second = { id: 22, title: 'Второй инцидент', status: 'new', severity: 'critical' };
const proposal = {
  id: 91, action: 'block_ip', analysis_version: 12, requires_confirmation: true,
  target: '192.0.2.18', asset_name: 'Тестовый актив', agent_id: '041', agent_name: 'Тестовый агент',
};
const analysis = {
  id: 12, created_at: '2026-10-25T00:00:00Z', recommended_action: 'block_ip',
  response_raw: {
    results: [{ action: 'block_ip', validation: { requires_confirmation: true },
      execution: { mode: 'pending_confirmation', executed: false } }],
  },
};
const detail = extra => ({ ...summary, analyses: [analysis], analysis_version: 12, events: [],
  action_plans: [], ...extra });

beforeEach(() => { request.mockReset(); });

async function selectFirst(user) {
  const view = render(<App user={user} />);
  fireEvent.click(await screen.findByRole('button', { name: /#11 · Первый инцидент/ }));
  return view;
}

function posts() {
  return request.mock.calls.filter(([, options]) => options?.method === 'POST');
}

it('prepares just the selected recommendation without dispatch, and an admin can review it after reload', async () => {
  let plans = [];
  request.mockImplementation(async (path, options) => {
    switch (path) {
      case '/incidents/page?limit=50&offset=0': return { items: [summary], total: 1, limit: 50, offset: 0, summary: { total: 1 } };
      case '/health': return { status: 'ok' };
      case '/incidents/11': return detail({ action_plans: plans });
      case '/incidents/11/prepare-action':
        expect(JSON.parse(options.body)).toEqual({ action: 'block_ip', analysis_version: 12 });
        plans = [proposal];
        return { plan: proposal };
      case '/incidents/11/confirm-action':
        expect(JSON.parse(options.body)).toEqual({ plan_id: 91, action: 'block_ip', analysis_version: 12 });
        plans = [];
        return { execution: { state: 'manager_accepted', executed: false } };
      default: throw new Error(`Unexpected mocked route: ${path}`);
    }
  });
  const view = await selectFirst({ username: 'operator', role: 'analyst' });
  fireEvent.click(await screen.findByRole('button', { name: 'Подготовить маршрут' }));
  const review = await screen.findByRole('region', { name: 'Маршрут реагирования' });
  expect(within(review).getByText(/только после подтверждения/)).toBeVisible();
  expect(within(review).queryByRole('button', { name: 'Подтвердить и отправить' })).toBeNull();
  expect(posts().map(([path]) => path)).toEqual(['/incidents/11/prepare-action']);
  view.unmount();

  await selectFirst({ username: 'supervisor', role: 'admin' });
  fireEvent.click(await screen.findByRole('button', { name: 'Открыть маршрут' }));
  const reviewed = await screen.findByRole('region', { name: 'Маршрут реагирования' });
  expect(within(reviewed).getByText('Тестовый агент (ID 041)')).toBeVisible();
  expect(within(reviewed).getByText('192.0.2.18')).toBeVisible();
  expect(posts()).toHaveLength(1);
  fireEvent.click(within(reviewed).getByRole('button', { name: 'Подтвердить и отправить' }));
  expect(await screen.findByText(/Принято менеджером, исполнение не подтверждено/)).toBeVisible();
  expect(posts().map(([path]) => path)).toEqual([
    '/incidents/11/prepare-action', '/incidents/11/confirm-action',
  ]);
});

it('does not present or dispatch a previously opened route after switching incidents', async () => {
  request.mockImplementation(async path => {
    switch (path) {
      case '/incidents/page?limit=50&offset=0': return { items: [summary, second], total: 2, limit: 50, offset: 0, summary: { total: 2 } };
      case '/health': return { status: 'ok' };
      case '/incidents/11': return detail({ action_plans: [proposal] });
      case '/incidents/22': return { ...second, analyses: [], analysis_version: 0, events: [], action_plans: [] };
      default: throw new Error(`Unexpected mocked route: ${path}`);
    }
  });
  await selectFirst({ username: 'supervisor', role: 'admin' });
  fireEvent.click(await screen.findByRole('button', { name: 'Открыть маршрут' }));
  await screen.findByRole('button', { name: 'Подтвердить и отправить' });
  fireEvent.click(await screen.findByRole('button', { name: /#22 · Второй инцидент/ }));
  await waitFor(() => expect(screen.queryByRole('region', { name: 'Маршрут реагирования' })).toBeNull());
  expect(posts()).toHaveLength(0);
});
