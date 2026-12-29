export function vpnPlanHasVerifiedRoute(plan) {
  const vpn = plan?.vpn;
  return plan?.action === 'terminate_vpn' && plan.requires_confirmation === true &&
    vpn?.profile === 'openvpn-community-v1' &&
    typeof vpn.server === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/.test(vpn.server) &&
    typeof vpn.account === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/.test(vpn.account) &&
    plan.target === vpn.account &&
    typeof vpn.certificate_serial === 'string' && /^[1-9][0-9]{0,47}$/.test(vpn.certificate_serial) &&
    BigInt(vpn.certificate_serial) < (1n << 159n) &&
    typeof vpn.certificate_fingerprint === 'string' && /^[a-f0-9]{64}$/.test(vpn.certificate_fingerprint);
}

export function reactionSucceeded(action, state) {
  return action === 'terminate_vpn'
    ? ['vpn_session_disconnected', 'vpn_blocked_no_session'].includes(state)
    : ['manager_accepted', 'confirmed'].includes(state);
}

export function actionPlanRequest(plan, version, isAdmin) {
  if (
    !plan || plan.analysis_version !== version ||
    !Number.isInteger(plan.id) || !plan.action || plan.action === 'disable_account' ||
    !plan.asset_name || !plan.target ||
    typeof plan.requires_confirmation !== 'boolean'
  ) return null;
  if (plan.action === 'terminate_vpn') {
    if (!isAdmin || !vpnPlanHasVerifiedRoute(plan)) return null;
  } else if (!plan.agent_id || !plan.agent_name || (plan.requires_confirmation && !isAdmin)) {
    return null;
  }
  return {
    path: plan.requires_confirmation ? 'confirm-action' : 'execute-action',
    body: { plan_id: plan.id, analysis_version: plan.analysis_version, action: plan.action },
  };
}

export function reactionStateLabel(state) {
  switch (state) {
    case 'confirmed': return 'Исполнение подтверждено';
    case 'vpn_session_disconnected': return 'VPN-доступ заблокирован, сессия разорвана';
    case 'vpn_blocked_no_session': return 'VPN-доступ заблокирован, активная сессия отсутствует';
    case 'vpn_access_restored': return 'VPN-доступ восстановлен';
    case 'vpn_restore_unverified': return 'Восстановление VPN-доступа не подтверждено';
    case 'vpn_blocked_session_unverified': return 'VPN-доступ заблокирован, разрыв сессии не подтверждён';
    case 'vpn_revoke_unknown': return 'Блокировка VPN не подтверждена; разрыв сессии не запускался';
    case 'manager_accepted': return 'Принято менеджером, исполнение не подтверждено';
    case 'dispatching': return 'Отправка начата, подтверждения нет';
    case 'delivery_unknown': return 'Доставка неизвестна, исполнение не подтверждено';
    case 'not_started': return 'Не отправлено';
    default: return 'Исполнение не подтверждено';
  }
}

export function rollbackStateLabel(state) {
  switch (state) {
    case 'confirmed': return 'Откат подтверждён';
    case 'manager_accepted': return 'Откат принят менеджером, исполнение не подтверждено';
    case 'dispatching': return 'Отправка отката начата, подтверждения нет';
    case 'delivery_unknown': return 'Доставка отката неизвестна';
    case 'not_started': return 'Откат не отправлен';
    default: return 'Откат не подтверждён';
  }
}

export function resetOutcomeMessage(rows = []) {
  const count = test => rows.filter(test).length;
  const unsupported = count(row => row.reason === 'rollback_not_supported');
  const confirmed = count(row => row.state === 'confirmed');
  const accepted = count(row => row.state === 'manager_accepted');
  const unknown = count(row => ['delivery_unknown', 'dispatching'].includes(row.state));
  const failed = rows.length - unsupported - confirmed - accepted - unknown;
  const parts = [];
  if (confirmed) parts.push(`Откат подтверждён: ${confirmed}`);
  if (accepted) parts.push(`Откат принят менеджером, исполнение не подтверждено: ${accepted}`);
  if (unknown) parts.push(`Результат отправки отката неизвестен: ${unknown}`);
  if (failed) parts.push(`Откат не подтверждён: ${failed}`);
  if (unsupported) parts.push(`Откат недоступен: ${unsupported}. Повторная команда не отправлена`);
  return parts.length ? parts.join('. ') : 'Отметки очищены';
}
