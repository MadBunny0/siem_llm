import React, { useEffect, useState } from 'react';
import { request } from '../api.js';

export const TRIAGE_PROFILE = 'linux_system_metadata_v1';
const STATES = {
  awaiting: 'Ожидание отчёта',
  collected: 'Отчёт получен',
  partial: 'Получен неполный отчёт',
  failed: 'Не удалось собрать метаданные',
};
const ERRORS = {
  report_timeout: 'Отчёт не поступил вовремя',
  report_invalid: 'Отчёт не прошёл проверку',
  report_unavailable: 'Отчёт недоступен',
  not_dispatched: 'Сбор не был отправлен',
  os_summary: 'Данные о версии Linux недоступны',
  event_channels: 'Метаданные каналов недоступны',
  event_metadata: 'Метаданные событий недоступны',
  service_state: 'Состояния служб недоступны',
};
const MAX_POLL_MS = 60_000;
const POLL_INTERVAL_MS = 3000;
const format = value => typeof value === 'boolean' ? (value ? 'Да' : 'Нет') :
  (typeof value === 'string' || typeof value === 'number') ? String(value).slice(0, 180) : null;

function Fields({ data, labels }) {
  return <dl>{Object.entries(labels).map(([key, label]) => {
    const value = key === 'channel' && data?.[key] === 'system_journal'
      ? 'Системный журнал' : format(data?.[key]);
    return value === null ? null : <React.Fragment key={key}><dt>{label}</dt><dd>{value}</dd></React.Fragment>;
  })}</dl>;
}

const PROFILES = {
  os_summary: ['Система Linux', { distribution: 'Дистрибутив', release: 'Версия', kernel: 'Ядро', architecture: 'Архитектура' }],
  event_channels: ['Системный журнал', { channel: 'Канал', available: 'Доступен', sample_count: 'Событий в выборке' }],
  event_metadata: ['События Linux', { event_id: 'ID', source: 'Источник', occurred_at: 'Время UTC', priority: 'Приоритет' }],
  service_state: ['Службы Linux', { service: 'Служба', state: 'Состояние' }],
};
export function TriageArtifacts({ incidentId, attemptId, state, requester = request }) {
  const [result, setResult] = useState(null);
  const [notice, setNotice] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    let next;
    const started = Date.now();
    setResult(null);
    setNotice('');
    const timeout = setTimeout(() => {
      controller.abort();
      clearTimeout(next);
      setNotice('Отчёт пока недоступен. Обновите карточку позднее.');
    }, MAX_POLL_MS);
    async function poll() {
      try {
        const response = await requester(`/incidents/${incidentId}/triage/${attemptId}`, { signal: controller.signal });
        if (controller.signal.aborted) return;
        if (response?.attempt_id !== attemptId || !Object.hasOwn(STATES, response.state)) {
          throw new Error('Unexpected triage response');
        }
        setResult(response);
        setNotice('');
        if (response.state !== 'awaiting') {
          clearTimeout(timeout);
          return;
        }
      } catch {
        if (controller.signal.aborted) return;
        setNotice('Отчёт пока недоступен.');
        if (state && !['queued', 'awaiting'].includes(state)) {
          clearTimeout(timeout);
          return;
        }
      }
      if (Date.now() - started + POLL_INTERVAL_MS < MAX_POLL_MS) next = setTimeout(poll, POLL_INTERVAL_MS);
    }
    poll();
    return () => {
      clearTimeout(next);
      clearTimeout(timeout);
      controller.abort();
    };
  }, [incidentId, attemptId, state, requester]);
  const displayed = result?.state || (state === 'failed' ? 'failed' : 'awaiting');
  const artifacts = Array.isArray(result?.artifacts) ? result.artifacts : [];
  const errors = Array.isArray(result?.errors) ? result.errors : [];
  return (
    <section className="result-item" aria-label="Метаданные Linux">
      <h4>Метаданные Linux</h4>
      <p role="status">{STATES[displayed]}</p>
      {notice && <p>{notice}</p>}
      {['collected', 'partial'].includes(displayed) && result?.collected_at &&
        <p>Время сбора: {format(result.collected_at)}</p>}
      {['collected', 'partial'].includes(displayed) && artifacts.slice(0, 20).map((artifact, index) => {
        const profile = Object.hasOwn(PROFILES, artifact?.kind) && PROFILES[artifact.kind];
        if (!profile) return null;
        const rows = Array.isArray(artifact.data) ? artifact.data : [artifact.data];
        return <div key={index}><h5>{profile[0]}</h5>
          {rows.slice(0, 50).map((row, n) => <Fields key={n} data={row} labels={profile[1]} />)}
        </div>;
      })}
      {errors.length > 0 && <ul>{errors.filter(code => typeof code === 'string' && Object.hasOwn(ERRORS, code)).slice(0, 20).map((code, i) => (
        <li key={i}>{ERRORS[code]}</li>
      ))}</ul>}
    </section>
  );
}
