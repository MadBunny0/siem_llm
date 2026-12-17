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

export function SourceReportedCause({ cause }) {
  if (!cause) return <p>Причина по этим событиям не установлена.</p>;
  return (
    <div aria-label="Причина из журнала">
      <h4>Причина по журналу (извлечена SIEM, не подтверждена отдельно)</h4>
      <blockquote><pre className="process-tree">{cause.quote}</pre></blockquote>
    </div>
  );
}

export function AssessmentEvidence({ assessment, decision, showSource = true }) {
  if (assessment.source === 'unverified_provider_v1') return (
    <section className="analysis-block" aria-label="Справочная оценка провайдера">
      <p>Оценка внешнего провайдера не проверена. Она доступна только справочно и не разрешает действий.</p>
      <p>{decision || 'Решение по инциденту принимает оператор независимо от оценки модели.'}</p>
    </section>
  );
  return (
    <section className="analysis-block" aria-label="Свидетельства SIEM">
      <h4>Независимое решение</h4>
      <p>{decision || 'Требуется проверка оператора. Действия не назначены.'}</p>
      {assessment.focus_label && <p>Фокус проверки: {assessment.focus_label}</p>}
      {showSource && <SourceReportedCause cause={assessment.source_reported_cause} />}
      {assessment.reported_cause ? (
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
