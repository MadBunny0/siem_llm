export function actionPlanRequest(plan, version, isAdmin) {
  if (
    !plan || plan.analysis_version !== version ||
    !Number.isInteger(plan.id) || !plan.action ||
    !plan.asset_name || !plan.agent_id || !plan.agent_name || !plan.target ||
    typeof plan.requires_confirmation !== 'boolean'
  ) return null;
  if (plan.requires_confirmation && !isAdmin) return null;
  return {
    path: plan.requires_confirmation ? 'confirm-action' : 'execute-action',
    body: { plan_id: plan.id, analysis_version: plan.analysis_version, action: plan.action },
  };
}

export function reactionStateLabel(state) {
  switch (state) {
    case 'confirmed': return 'Исполнение подтверждено';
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
