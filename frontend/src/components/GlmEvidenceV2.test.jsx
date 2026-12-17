import React from 'react';
import { render, screen, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { AssessmentEvidence } from './AssessmentEvidence.jsx';
import SeverityFactors from './SeverityFactors.jsx';

it('separates a GLM true positive from the evidence check that did not confirm it', () => {
  render(<AssessmentEvidence assessment={{source:'zai_evidence_v2', model_output:{verdict:'true_positive'},
    evidence_check:{state:'not_confirmed', detail:'Связь событий не установлена.', evidence_event_ids:[14,18]}}}/>);
  expect(screen.getByText('Вердикт GLM:').parentElement).toHaveTextContent('True Positive');
  const check=screen.getByRole('region',{name:'Проверка доказательств SIEM'});
  expect(check).toHaveTextContent('Данных недостаточно');
  expect(check).toHaveTextContent('#14, #18');
});
it('separates the numeric risk from the final Medium severity and its evidence', () => {
  render(<SeverityFactors factors={{severity:'medium', basis:'risk_score', risk:{score:21,severity:'low'},
    auto_decision:{reason:'data_supported_true_positive',from:'low',to:'medium',detail:'Данные поддерживают повышение.',evidence_event_ids:[27]}}}/>);
  expect(within(screen.getByTestId('sf-risk')).getByText('21/100')).toBeVisible();
  const raise=screen.getByTestId('sf-evidence-escalation');
  expect(raise).toHaveTextContent(/low\s*→\s*medium/);
  expect(raise).toHaveTextContent('#27');
});
