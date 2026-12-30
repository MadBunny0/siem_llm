import React from 'react';

export function FailedAnalysis({ error, hasHistory }) {
  return (
    <div className="alert error" role="alert">
      <div>Анализ не завершился{error ? `: ${error}` : ''}</div>
      <div>Доступны исходные события SIEM. Вывод модели не получен.</div>
      {hasHistory && <div>Ниже показан предыдущий анализ, не результат этого задания.</div>}
    </div>
  );
}

export function SourceAlertEvidence({ evidence }) {
  if (!evidence?.length) return null;
  return (
    <div className="analysis-block">
      <label>Сверка с исходным правилом в SIEM</label>
      <ul>
        {evidence.map(event => (
          <li key={event.event_id}>
            Событие #{event.event_id}{' '}
            {event.state === 'matched' ? (
              <ul>
                {event.matches.map((match, index) => (
                  <li key={index}><code>{match.predicate}</code> · поле <code>{match.field_path}</code> · «{match.quote}»</li>
                ))}
              </ul>
            ) : event.state === 'no_match' ? '· Совпадений в доступной записи нет' :
              '· Совпадение не удалось проверить'}
          </li>
        ))}
      </ul>
    </div>
  );
}

export function SourceReportedCause({ cause }) {
  if (!cause) return <p>Причина по этим событиям не установлена.</p>;
  return (
    <div aria-label="Причина из журнала">
      <h4>Причина по журналу (извлечена SIEM, не подтверждена отдельно)</h4>
      <blockquote><pre className="process-tree">{cause.quote}</pre></blockquote>
    </div>
  );
}

const GLM_VERDICTS = {
  true_positive: 'True Positive',
  false_positive: 'False Positive',
  valid_action: 'Разрешённая активность',
  pending: 'Требует проверки',
};

const EVIDENCE_STATES = {
  confirmed: 'Уровень повышен: Low → Medium. Вывод модели подтверждён записями SIEM.',
  not_confirmed: 'Данных недостаточно для подтверждения вывода — автоповышение не применено.',
  not_applicable: 'Автоповышение не применено.',
};

// Сверка пары «валидация отклонила → запись выполнена» имеет предмет только у
// контролируемого импорта. Для обычного инцидента достаточно одной строки, почему
// уровень не менялся: пояснение про импорт рядом с True Positive выглядело противоречием.
const NOT_APPLICABLE_REASONS = {
  no_true_positive: 'Вердикт модели — не True Positive.',
  ordinary_incident: 'Автоповышение по вердикту модели предусмотрено только для контролируемого импорта данных. Уровень остальных Low-инцидентов меняет оператор.',
};

function GlmEvidenceCheck({ assessment }) {
  const check = assessment.evidence_check || {};
  const model = assessment.model_output || {};
  const ids = (check.evidence_event_ids || []).filter(Number.isInteger);
  const notApplicable = check.state === 'not_applicable';
  return (
    <>
      <div><strong>Вердикт:</strong> {GLM_VERDICTS[model.verdict] || 'Не указан'}</div>
      {model.verdict_reason && <p>{model.verdict_reason}</p>}
      <section aria-label="Сверка SIEM для автоповышения уровня">
        <h4>Автоповышение уровня</h4>
        <p>{EVIDENCE_STATES[check.state] || 'Результат сверки не указан'}</p>
        {notApplicable && (
          <p>{model.verdict === 'true_positive'
            ? NOT_APPLICABLE_REASONS.ordinary_incident
            : NOT_APPLICABLE_REASONS.no_true_positive}</p>
        )}
        {!notApplicable && check.detail && <p>{check.detail}</p>}
        {ids.length > 0 && <p>События проверки: {ids.map(id => `#${id}`).join(', ')}</p>}
      </section>
    </>
  );
}

export function AssessmentEvidence({ assessment, decision, showSource = true }) {
  // Вопрос «почему произошло» поднимается, только если в журнале были заявленные причины
  // (или запись сделана до того, как это поле появилось). Для атаки без таких фраз
  // строки «причина не установлена» рядом с вердиктом True Positive вводили в заблуждение.
  const causeApplicable = assessment.cause_candidates_offered === undefined ||
    assessment.cause_candidates_offered > 0;
  // Фокус проверки — подсказка оператору, что сверить; нужна только без вердикта.
  const modelVerdict = assessment.model_output?.verdict;
  const focusUseful = !modelVerdict || modelVerdict === 'pending';
  if (assessment.source === 'unverified_provider_v1') return (
    <section className="analysis-block" aria-label="Непроверенная оценка провайдера">
      <p>Оценка внешнего провайдера не проверена. Она доступна только справочно и не разрешает действий.</p>
      <p>{decision || 'Решение по инциденту принимает оператор независимо от оценки модели.'}</p>
    </section>
  );
  return (
    <section className="analysis-block" aria-label="Свидетельства SIEM">
      {assessment.source === 'zai_evidence_v2' && <GlmEvidenceCheck assessment={assessment} />}
      <h4>Решение SIEM</h4>
      <p>{decision || 'Требуется проверка оператора. Действия не назначены.'}</p>
      {focusUseful && assessment.focus_label && <p>Фокус проверки: {assessment.focus_label}</p>}
      {showSource && causeApplicable && <SourceReportedCause cause={assessment.source_reported_cause} />}
      {!causeApplicable ? null : assessment.reported_cause ? (
        assessment.reported_cause.event_id === assessment.source_reported_cause?.event_id &&
        assessment.reported_cause.quote === assessment.source_reported_cause?.quote
          ? <p>Модель выделила ту же причину.</p>
          : <div aria-label="Причина, выбранная моделью">
              <h4>Фрагмент причины, выбранный моделью</h4>
              <blockquote><pre className="process-tree">{assessment.reported_cause.quote}</pre></blockquote>
            </div>
      ) : <p>Модель не выделила причину.</p>}
      <h4>События, выбранные моделью</h4>
      <p>Факты приведены дословно из SIEM, а не сгенерированы моделью.</p>
      <ul>{(assessment.evidence || []).map(event => (
        <li key={event.event_id}>
          <div>Событие #{event.event_id} · {event.event_type}</div>
          <blockquote><pre className="process-tree">{event.message}</pre></blockquote>
        </li>
      ))}</ul>
    </section>
  );
}
