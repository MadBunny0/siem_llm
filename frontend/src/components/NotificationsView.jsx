// История записей, без подтверждения доставки или отправки новых сообщений.
// Вынесено из main.jsx (stage-19-legacy-cleanup); загрузка — общий хук
// useListResource (legacy-cleanup).

import React from 'react';
import { useListResource } from '../hooks/useListResource.js';
import { formatDate } from '../lib/helpers.js';
import { NOTIFICATION_STATUS_CLASS } from '../constants.js';

/* ==================== Вкладка «Уведомления» ==================== */

export default function NotificationsView() {
  // ?limit=200 (legacy-cleanup): последние 200 вместо всей таблицы
  const { items, loading, error, load } = useListResource('/notifications', { query: '?limit=200' });

  return (
    <div className="panel tab-panel">
      <div className="panel-head">
        <div>
          <h2>История уведомлений</h2>
          <p>Сохранённые записи. Автоматическая отправка не настроена.</p>
        </div>
        <button className="ghost" onClick={load} disabled={loading}>{loading ? <><span className="spinner spinner-dark"></span> Обновление...</> : '↻ Обновить'}</button>
      </div>
      {error && <div className="alert error">⚠ {error}</div>}
      {loading ? (
        <div className="empty">Загрузка данных...</div>
      ) : items.length === 0 ? (
        <div className="empty">
          <div className="empty-icon">✉</div>
          <h3>Нет сохранённых записей</h3>
          <p>Здесь отображается история, если записи были созданы раньше.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Тип события</th>
                <th>Получатель</th>
                <th>Канал</th>
                <th>Статус в журнале</th>
                <th>Инцидент</th>
                <th className="nowrap">Дата</th>
              </tr>
            </thead>
            <tbody>
              {items.map(n => (
                <tr key={n.id}>
                  <td><span className="badge badge-event">{n.event_type}</span></td>
                  <td>{n.recipient || '—'}</td>
                  <td><span className="chip">{n.channel || '—'}</span></td>
                  <td>
                    <span className={`badge ${NOTIFICATION_STATUS_CLASS[n.status] || 'status-new'}`}>{n.status}</span>
                  </td>
                  <td>{n.incident_id !== null && n.incident_id !== undefined ? `#${n.incident_id}` : '—'}</td>
                  <td className="nowrap">{formatDate(n.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
