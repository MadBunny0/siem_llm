import React from 'react';
import { render, screen, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { AssessmentEvidence } from './AssessmentEvidence.jsx';
import SeverityFactors from './SeverityFactors.jsx';

it('separates a GLM true positive from the evidence check that did not confirm it', () => {
  render(<AssessmentEvidence assessment={{source:'zai_evidence_v2', model_output:{verdict:'true_positive',
    verdict_reason:'В записи #14 зафиксирован запрос с вредоносной полезной нагрузкой.'},
    evidence_check:{state:'not_confirmed', detail:'Связь событий не установлена.', evidence_event_ids:[14,18]}}}/>);
  expect(screen.getByText('Вердикт:').parentElement).toHaveTextContent('True Positive');
  expect(screen.queryByText(/GLM/i)).toBeNull();
  expect(screen.getByText('В записи #14 зафиксирован запрос с вредоносной полезной нагрузкой.')).toBeVisible();
  const check=screen.getByRole('region',{name:'Сверка SIEM для автоповышения уровня'});
  expect(check).toHaveTextContent('Данных недостаточно');
  expect(check).toHaveTextContent('#14, #18');
});
it('explains a skipped promotion in one line for an ordinary low incident', () => {
  render(<AssessmentEvidence assessment={{source:'zai_evidence_v2', model_output:{verdict:'true_positive',
    verdict_reason:'В записи #3 зафиксирован запрос DNS-записей домена.', reported_cause:null},
    evidence_check:{state:'not_applicable', evidence_event_ids:[],
      detail:'Сверка пары «валидация отклонила → запись выполнена» относится к контролируемому импорту и к этому инциденту не применяется.'},
    cause_candidates_offered:0, focus_label:'Событие на узле', evidence:[]}}/>);
  expect(screen.getByText('Вердикт:').parentElement).toHaveTextContent('True Positive');
  const check=screen.getByRole('region',{name:'Сверка SIEM для автоповышения уровня'});
  expect(check).toHaveTextContent('только для контролируемого импорта');
  expect(check).not.toHaveTextContent('валидация отклонила');
  // рядом с True Positive — ни «причина не установлена», ни «модель не выделила причину»
  expect(screen.queryByText(/Причина по/)).toBeNull();
  expect(screen.queryByText(/Фокус проверки/)).toBeNull();
  expect(screen.queryByText('Модель не выделила причину.')).toBeNull();
});
it('separates the numeric risk from the final Medium severity and its evidence', () => {
  render(<SeverityFactors factors={{severity:'medium', basis:'risk_score', risk:{score:21,severity:'low'},
    auto_decision:{reason:'data_supported_true_positive',from:'low',to:'medium',detail:'Данные поддерживают повышение.',evidence_event_ids:[27]}}}/>);
  expect(within(screen.getByTestId('sf-risk')).getByText('21/100')).toBeVisible();
  const raise=screen.getByTestId('sf-evidence-escalation');
  expect(raise).toHaveTextContent(/low\s*→\s*medium/);
  expect(raise).toHaveTextContent('#27');
});
