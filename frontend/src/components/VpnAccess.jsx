import React, { useRef, useState } from 'react';
import { request } from '../api.js';

const labels = {
  continue: 'Продолжить отключение VPN',
  restore: 'Восстановить VPN-доступ',
};

export function VpnAccess({ incidentId, attemptId, disabled, onUpdated }) {
  const [result, setResult] = useState(null);
  const [operation, setOperation] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const pending = useRef(false);

  async function submit(action) {
    if (pending.current || disabled) return;
    if (action !== 'status' && !result?.available_operations.includes(action)) return;
    pending.current = true;
    setBusy(true);
    setError('');
    setOperation(null);
    const options = { method: 'POST' };
    if (action !== 'status') options.body = JSON.stringify({ observation_id: result.observation_id });
    try {
      const updated = await request(`/incidents/${incidentId}/vpn/${attemptId}/${action}`, options);
      setResult(updated);
      await onUpdated(incidentId, updated);
    } catch (e) {
      setError(e.message);
      setResult(null);
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  return (
    <section aria-label="Управление VPN-доступом" className="result-item">
      <button type="button" className="ghost" onClick={() => submit('status')} disabled={busy || disabled}>
        Проверить состояние VPN
      </button>
      {result?.detail && <p role="status">{result.detail}</p>}
      {error && <p role="alert">{error}</p>}
      {result?.available_operations.map(action => (
        <button type="button" key={action} className="pb-action-btn"
          disabled={busy || disabled} onClick={() => setOperation(action)}>
          {labels[action]}
        </button>
      ))}
      {operation && (
        <section aria-label="Подтверждение VPN-операции">
          <h3>{labels[operation]}</h3>
          <dl>
            <dt>Защищаемый актив</dt><dd>{result.asset_name}</dd>
            <dt>VPN-сервер</dt><dd>{result.server}</dd>
            <dt>Учётная запись (CN сертификата)</dt><dd>{result.account}</dd>
            <dt>Серийный номер сертификата</dt><dd>{result.certificate_serial}</dd>
            <dt>Отпечаток SHA-256</dt><dd style={{ overflowWrap: 'anywhere' }}>{result.certificate_fingerprint}</dd>
          </dl>
          <button type="button" className="ghost" onClick={() => setOperation(null)}>Отмена</button>
          <button type="button" className="primary" onClick={() => submit(operation)} disabled={busy || disabled}>
            {operation === 'restore' ? 'Подтвердить восстановление VPN' : 'Подтвердить отключение VPN'}
          </button>
        </section>
      )}
    </section>
  );
}
