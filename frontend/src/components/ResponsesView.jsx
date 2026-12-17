// Журнал отправки реакций, а не сведения о состоянии машин.
import React, { useState } from 'react';
import { useListResource } from '../hooks/useListResource.js';
import { formatDate, RESPONSE_ACTION_RU } from '../lib/helpers.js';

import { reactionStateLabel, rollbackStateLabel } from '../lib/actionPlans.js';

const REFRESH_MS = 10000;

function ResponsesView({ request }) {
  const [updatedAt, setUpdatedAt] = useState(null);
  const { items, loading, error, load } = useListResource('/responses/state', {
    pollMs: REFRESH_MS,
    requester: request,
    onLoaded: () => setUpdatedAt(new Date()),
  });

  return (
    <div className="panel tab-panel">
      <div className="panel-head">
        <div>
          <h2>Реакции на ВМ</h2>
          <p>
            Журнал команд реагирования и отката. Приём команды Wazuh Manager
            не подтверждает её исполнение агентом{updatedAt ? ` · обновлено: ${formatDate(updatedAt)}` : ''}
          </p>
        </div>
        <button className="ghost" onClick={load} disabled={loading}>{loading ? <><span className="spinner spinner-dark"></span> Обновление...</> : '↻ Обновить'}</button>
      </div>
      {error && <div className="alert error">⚠ {error}</div>}
      {loading && items.length === 0 ? (
        <div className="empty">Загрузка данных...</div>
      ) : items.length === 0 ? (
        <div className="empty">
          <div className="empty-icon">⬡</div>
          <h3>Попыток реагирования нет</h3>
          <p>Отправленные в карточке инцидента команды и результаты попыток отправки появятся здесь.</p>
        </div>
      ) : (
        <div className="responses-grid">
          {items.map((item) => (
            <div className="responses-card" key={`${item.asset}-${item.incident_id}`}>
              <div className="responses-head">
                <strong>{item.asset}</strong>
                <span className="responses-incident">инцидент #{item.incident_id}</span>
              </div>
              <div className="responses-actions">
                {(item.actions || []).map((a, i) => (
                  <div
                    className="responses-action"
                    key={`${a.action}-${i}`}
                    data-testid={`resp-${a.action}-${item.incident_id}`}
                    title={RESPONSE_ACTION_RU[a.action] || a.action}
                  >
                    <span>
                      {RESPONSE_ACTION_RU[a.action] || a.action}
                      {a.target ? <>: <b>{a.target}</b></> : null}
                    </span>
                    <span className="responses-meta">
                      {reactionStateLabel(a.state)} · {a.by || '—'} · {formatDate(a.at)}
                      {a.rollback_state ? <><br />{rollbackStateLabel(a.rollback_state)}</> : null}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default ResponsesView;
