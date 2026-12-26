// Вкладка «Анализы»: имя модели, которой сделан разбор, в интерфейсе не показывается.
import React from 'react';
import { render, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';

vi.mock('../hooks/useListResource.js', () => ({
  useListResource: () => ({
    items: [{
      id: 41, incident_id: 30, model: 'glm-4.6', attack_type: null, confidence: null,
      recommended_action: null, explanation: 'Модель выбрала фокус и события.',
      created_at: '2026-12-26T16:49:54+00:00',
    }],
    loading: false, error: '', load: () => {},
  }),
}));

import AnalysesView from './AnalysesView.jsx';

it('показывает историю анализов без имени модели', () => {
  render(<AnalysesView onOpenIncident={() => {}} />);
  expect(screen.getByRole('button', { name: '#30' })).toBeInTheDocument();
  expect(screen.queryByText('glm-4.6')).toBeNull();
  expect(screen.queryByRole('columnheader', { name: 'Модель' })).toBeNull();
});
