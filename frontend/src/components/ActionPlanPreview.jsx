import React, { useEffect, useRef } from 'react';
import { actionPlanRequest, vpnPlanHasVerifiedRoute } from '../lib/actionPlans.js';

export function ActionPlanPreview({ plan, version, isAdmin, busy, onCancel, onDispatch }) {
  const section = useRef(null);
  const planId = plan?.id;
  useEffect(() => {
    section.current?.scrollIntoView?.({ block: 'nearest' });
    section.current?.focus({ preventScroll: true });
  }, [planId]);
  const request = actionPlanRequest(plan, version, isAdmin);
  if (!plan || plan.analysis_version !== version) return null;
  const vpnAction = plan.action === 'terminate_vpn';
  const vpnVerified = vpnAction && vpnPlanHasVerifiedRoute(plan);
  return (
    <section aria-label="Маршрут реагирования" className="result-item" tabIndex={-1} ref={section}>
      <h3>Проверьте маршрут реагирования</h3>
      <dl>
        <dt>Действие</dt><dd>{plan.action}</dd>
        <dt>Цель действия</dt><dd>{plan.target}</dd>
        <dt>Защищаемый актив</dt><dd>{plan.asset_name}</dd>
        {vpnAction ? vpnVerified && <>
          <dt>VPN-сервер</dt><dd>{plan.vpn.server}</dd>
          <dt>Учётная запись (CN сертификата)</dt><dd>{plan.vpn.account}</dd>
          <dt>Серийный номер сертификата</dt><dd>{plan.vpn.certificate_serial}</dd>
          <dt>Отпечаток SHA-256</dt><dd style={{ overflowWrap: 'anywhere' }}>{plan.vpn.certificate_fingerprint}</dd>
        </> : <><dt>Агент-получатель</dt><dd>{plan.agent_name} (ID {plan.agent_id})</dd></>}
        <dt>Версия анализа</dt><dd>{version || 'Без анализа'}</dd>
      </dl>
      {vpnAction && (vpnVerified
        ? <p>Порядок: серверный запрет VPN-доступа → разрыв только этой сессии. Требуется подтверждение администратора.</p>
        : <p role="alert">Закреплённые сервер и сертификат не подтверждены. Старый маршрут нельзя отправить.</p>)}
      {plan.requires_confirmation && !isAdmin && (
        <p>План сохранён. Отправка возможна только после подтверждения администратором.</p>
      )}
      <button type="button" className="ghost" onClick={onCancel} disabled={busy}>Закрыть маршрут</button>
      {request && (
        <button type="button" className="primary" onClick={() => onDispatch(request)} disabled={busy}>
          {plan.requires_confirmation ? 'Подтвердить и отправить' : 'Отправить команду'}
        </button>
      )}
    </section>
  );
}
