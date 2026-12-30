import React from 'react';
import { render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { AssessmentEvidence, SourceAlertEvidence } from './AssessmentEvidence.jsx';

const evidence = { event_id: 7, event_type: 'qa', message: '  Строки отклонены из-за пустого поля версии.  ' };
it('displays the exact reported fragment without independently confirming it', () => {
  render(<AssessmentEvidence assessment={{source:'ollama_evidence_v1', evidence:[evidence],
    source_reported_cause:{event_id:7, quote:'из-за пустого поля версии'}}} />);
  expect(screen.getByText('Причина по журналу (извлечена SIEM, не подтверждена отдельно)')).toBeVisible();
  expect(screen.getByLabelText('Причина из журнала').querySelector('pre').textContent).toBe('из-за пустого поля версии');
  expect(screen.getByText('Событие #7 · qa').nextElementSibling.querySelector('pre').textContent).toBe(evidence.message);
});
it('does not imply a cause if none was reported', () => {
  render(<AssessmentEvidence assessment={{source:'ollama_evidence_v1', evidence:[evidence], reported_cause:null}} />);
  expect(screen.getByText('Причина по этим событиям не установлена.')).toBeVisible();
  expect(screen.getByText('Модель не выделила причину.')).toBeVisible();
  expect(screen.queryByLabelText('Причина из журнала')).toBeNull();
});

it('shows the verified GLM selection without duplicating or independently confirming the source cause', () => {
  const cause = {event_id:7, quote:'из-за пустого поля версии'};
  render(<AssessmentEvidence assessment={{source:'zai_evidence_v1', evidence:[evidence],
    source_reported_cause:cause, reported_cause:cause}} />);
  expect(screen.getByRole('region', {name:'Свидетельства SIEM'})).toBeVisible();
  expect(screen.getByText('Модель выделила ту же причину.')).toBeVisible();
  expect(screen.getAllByText(cause.quote, {exact:true})).toHaveLength(1);
  expect(screen.queryByLabelText('Непроверенная оценка провайдера')).toBeNull();
});


it('shows verified source predicates and flags uncheckable events separately', () => {
  render(<SourceAlertEvidence evidence={[
    {event_id: 7, state: 'matched', matches: [
      {predicate: 'http.response.status_code: 415', field_path: 'http.response.status_code', quote: '415'},
    ]},
    {event_id: 8, state: 'unverifiable', matches: []},
  ]} />);
  expect(screen.getByText('http.response.status_code: 415')).toBeVisible();
  expect(screen.getByText('http.response.status_code')).toBeVisible();
  expect(screen.getByText(/Событие #8.*Совпадение не удалось проверить/)).toBeVisible();
});
