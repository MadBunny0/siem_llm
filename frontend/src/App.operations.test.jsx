
import React from 'react';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import App from './App.jsx';
import { request } from './api.js';

vi.mock('./api.js', () => ({ request: vi.fn() }));

const first = { id: 11, title: 'Первый инцидент', status: 'new', severity: 'critical' };
const second = { id: 22, title: 'Второй инцидент', status: 'new', severity: 'high' };
const summary = { total: 97, critical: 8, high: 12, active: 82 };
const page = (items, total = items.length, offset = 0) => ({ items, total, limit: 50, offset, summary });
const detail = extra => ({ ...first, analyses: [], analysis_version: 0, events: [], action_plans: [], ...extra });
const currentUser = { username: 'operator', role: 'analyst' };
const deferred = () => {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
};
const selectFirst = async () => {
  fireEvent.click(await screen.findByRole('button', { name: /#11 · Первый инцидент/ }));
};

beforeEach(() => { request.mockReset(); });

it('paginates on the server, keeps an off-page selected incident and shows global counters', async () => {
  const pageA = [first, ...Array.from({ length: 49 }, (_, n) => ({
    ...first, id: n + 100, title: 'Другой инцидент ' + n,
  }))];
  let total = 51;
  request.mockImplementation(async path => {
    switch (path) {
      case '/incidents/page?limit=50&offset=0': return page(pageA, total);
      case '/incidents/page?limit=50&offset=50': return page(total > 50 ? [second] : [], total, 50);
      case '/incidents/11': return detail();
      case '/health': return { status: 'ok' };
      default: throw new Error('Unexpected mocked route: ' + path);
    }
  });
  render(<App user={currentUser} />);
  await selectFirst();
  expect(screen.getByText('Показано: 1–50 из 51')).toBeVisible();
  expect(screen.getByText('97')).toBeVisible();
  fireEvent.click(screen.getByRole('button', { name: 'Далее' }));
  expect(await screen.findByText('Показано: 51–51 из 51')).toBeVisible();
  expect(screen.getByRole('heading', { name: 'Первый инцидент' })).toBeVisible();
  expect(screen.getByRole('button', { name: /#22 · Второй инцидент/ })).toBeVisible();
  expect(screen.getByRole('button', { name: 'Далее' })).toBeDisabled();
  total = 50;
  fireEvent.click(screen.getByRole('button', { name: /Обновить/ }));
  expect(await screen.findByText('Показано: 1–50 из 50')).toBeVisible();
  expect(screen.getByRole('heading', { name: 'Первый инцидент' })).toBeVisible();
});

it('applies server search and ignores a late page response from the previous filter', async () => {
  const stale = deferred();
  request.mockImplementation(async path => {
    if (path === '/health') return { status: 'ok' };
    const query = new URL(path, 'http://mock.local');
    if (query.pathname !== '/incidents/page') throw new Error('Unexpected mocked route: ' + path);
    if (query.searchParams.get('search') === 'первый') return stale.promise;
    if (query.searchParams.get('search') === 'второй') {
      expect(query.searchParams.get('offset')).toBe('0');
      expect(query.searchParams.get('severity')).toBe('high');
      return page([second]);
    }
    return page([first, second]);
  });
  render(<App user={currentUser} />);
  await screen.findByText('Показано: 1–2 из 2');
  const input = screen.getByPlaceholderText('Поиск по инцидентам...');
  fireEvent.click(screen.getByRole('button', { name: 'Высокий' }));
  fireEvent.change(input, { target: { value: 'первый' } });
  await waitFor(() => expect(request.mock.calls.some(([path]) => path.includes('search=') && decodeURIComponent(path).includes('первый'))).toBe(true));
  fireEvent.change(input, { target: { value: 'второй' } });
  await screen.findByText('Показано: 1–1 из 1');
  await act(async () => { stale.resolve(page([first])); });
  expect(screen.getByRole('button', { name: /#22 · Второй инцидент/ })).toBeVisible();
  expect(screen.queryByRole('button', { name: /#11 · Первый инцидент/ })).toBeNull();
});

it('resumes the saved job on reload and shows its analysis even if another analysis is newer', async () => {
  const completion = deferred();
  let finished = false;
  const old = { id: 60, recommended_action: 'monitor', created_at: '2026-10-25T00:00:00Z' };
  const unrelated = { id: 61, recommended_action: 'collect_evidence', created_at: '2026-10-26T00:00:00Z' };
  request.mockImplementation(async path => {
    switch (path) {
      case '/incidents/page?limit=50&offset=0': return page([first]);
      case '/health': return { status: 'ok' };
      case '/incidents/11': return finished
        ? detail({ analyses: [old, unrelated], analysis_version: 61 })
        : detail({ analysis_job: { id: 45, incident_id: 11, state: 'queued' } });
      case '/incidents/11/analysis-jobs/45': return completion.promise;
      default: throw new Error('Unexpected mocked route: ' + path);
    }
  });
  const { container } = render(<App user={currentUser} />);
  await selectFirst();
  expect(await screen.findByRole('button', { name: 'Анализ в очереди' })).toBeDisabled();
  finished = true;
  await act(async () => {
    completion.resolve({ id: 45, incident_id: 11, state: 'completed', analysis_id: 60 });
  });
  await waitFor(() => expect(within(container.querySelector('.recommendation')).getByText('monitor')).toBeVisible());
  expect(request.mock.calls.some(([, options]) => options?.method === 'POST')).toBe(false);
});

it('uses the exact ID returned by analyze and reports its failure without inferring completion', async () => {
  const failed = deferred();
  request.mockImplementation(async (path, options) => {
    switch (path) {
      case '/incidents/page?limit=50&offset=0': return page([first]);
      case '/health': return { status: 'ok' };
      case '/incidents/11': return detail({ source_reported_cause: {event_id: 41, quote: 'из-за неполных данных'} });
      case '/incidents/11/analyze':
        expect(options.method).toBe('POST');
        return { incident_id: 11, job_id: 72, analysis: { scheduled: true, job_id: 72, state: 'running' } };
      case '/incidents/11/analysis-jobs/72': return failed.promise;
      default: throw new Error('Unexpected mocked route: ' + path);
    }
  });
  render(<App user={currentUser} />);
  await selectFirst();
  fireEvent.click(await screen.findByRole('button', { name: /Запустить интеллектуальный анализ/ }));
  expect(await screen.findByRole('button', { name: 'Выполняется анализ...' })).toBeDisabled();
  await act(async () => { failed.resolve({ id: 72, incident_id: 11, state: 'failed', error: 'Ошибка тестового анализатора' }); });
  expect(await screen.findByRole('alert')).toHaveTextContent('Ошибка тестового анализатора');
  expect(screen.getByRole('alert')).toHaveTextContent('Доступны исходные события SIEM. Вывод модели не получен.');
  expect(screen.getByLabelText('Причина из журнала').querySelector('pre').textContent).toBe('из-за неполных данных');
  expect(screen.queryByRole('heading', { name: 'Результат анализа' })).toBeNull();
  expect(screen.getByRole('button', { name: /Запустить интеллектуальный анализ/ })).toBeEnabled();
});


it('cancels the old job poll and ignores its late completion when switching incidents', async () => {
  const completion = deferred();
  let signal;
  request.mockImplementation(async (path, options) => {
    switch (path) {
      case '/incidents/page?limit=50&offset=0': return page([first, second]);
      case '/health': return { status: 'ok' };
      case '/incidents/11':
        return detail({ analysis_job: { id: 45, incident_id: 11, state: 'running' } });
      case '/incidents/11/analysis-jobs/45':
        signal = options.signal;
        return completion.promise;
      case '/incidents/22':
        return { ...second, analyses: [], analysis_version: 0, events: [], action_plans: [] };
      default: throw new Error('Unexpected mocked route: ' + path);
    }
  });
  render(<App user={currentUser} />);
  await selectFirst();
  await screen.findByRole('button', { name: 'Выполняется анализ...' });
  await waitFor(() => expect(signal).toBeDefined());
  fireEvent.click(screen.getByRole('button', { name: /#22 · Второй инцидент/ }));
  expect(screen.getByRole('heading', { name: 'Второй инцидент' })).toBeVisible();
  expect(signal.aborted).toBe(true);
  await act(async () => {
    completion.resolve({ id: 45, incident_id: 11, state: 'completed', analysis_id: 60 });
  });
  expect(request.mock.calls.filter(([path]) => path === '/incidents/11')).toHaveLength(1);
  expect(screen.queryByRole('heading', { name: 'Результат анализа' })).toBeNull();
});

it('shows that a model recommendation lacks independent confirmation', async () => {
  const review = {
    id: 64,
    created_at: '2026-10-25T00:00:00Z',
    recommended_action: 'valid_action',
    response_raw: {
      recommendation: { verdict: 'False Positive', summary: 'Синтетическое наблюдение.' },
      auto_decision: { state: 'kept_open', reason: 'independent_authorization_missing' },
    },
  };
  request.mockImplementation(async (path) => {
    switch (path) {
      case '/incidents/page?limit=50&offset=0': return page([first]);
      case '/health': return { status: 'ok' };
      case '/incidents/11': return detail({ analyses: [review], analysis_version: review.id });
      default: throw new Error('Unexpected mocked route: ' + path);
    }
  });
  render(<App user={currentUser} />);
  await selectFirst();
  expect(await screen.findByText(/Независимого подтверждения нет; инцидент оставлен открытым/)).toBeVisible();
  expect(screen.queryByText('✓ Проверено')).toBeNull();
  expect(request.mock.calls.some(([, options]) => options?.method === 'POST')).toBe(false);
});
