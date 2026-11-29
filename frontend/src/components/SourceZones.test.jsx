// Тесты блока «Источники активности» (правка заказчика №3) — по образцу
// SeverityFactors.test.jsx: данные чисто пропсами, проверки текста и testid'ов.

import React from 'react';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import SourceZones from './SourceZones.jsx';

describe('SourceZones — справочник подсетей-источников', () => {
  it('internal-источник: бейдж «внутрикорпоративный» + имя зоны и CIDR', async () => {
    render(
      <SourceZones
        zones={[
          {
            src_ip: '10.174.20.15',
            zone_type: 'internal',
            zone_name: 'Внутрикорпоративный скрапер (Web-команда)',
            cidr: '10.174.20.0/24',
          },
        ]}
      />
    );
    const block = await screen.findByTestId('source-zones');
    expect(block).toBeTruthy();
    const item = screen.getByTestId('source-zone-item');
    expect(item.textContent).toContain('внутрикорпоративный');
    expect(item.textContent).toContain('10.174.20.15');
    expect(item.textContent).toContain('Внутрикорпоративный скрапер (Web-команда)');
    expect(item.textContent).toContain('(10.174.20.0/24)');
    const badge = item.querySelector('.sz-badge.sz-internal');
    expect(badge).toBeTruthy();
  });

  it('external-источник из справочника: бейдж «внешний» + имя зоны', async () => {
    render(
      <SourceZones
        zones={[{ src_ip: '45.139.10.55', zone_type: 'external', zone_name: 'Внешний сегмент (интернет)', cidr: '45.139.10.0/24' }]}
      />
    );
    const item = await screen.findByTestId('source-zone-item');
    expect(item.querySelector('.sz-badge.sz-external').textContent).toBe('внешний');
    expect(item.textContent).toContain('Внешний сегмент (интернет)');
  });

  it('источник вне справочника: «внешний» + пометка «не найден»', async () => {
    render(<SourceZones zones={[{ src_ip: '10.174.0.50', zone_type: 'external', zone_name: null, cidr: null }]} />);
    const item = await screen.findByTestId('source-zone-item');
    expect(item.textContent).toContain('10.174.0.50');
    expect(item.textContent).toContain('не найден в справочнике подсетей');
    expect(item.querySelector('.sz-badge.sz-external')).toBeTruthy();
  });

  it('нет источников → пустое состояние', async () => {
    render(<SourceZones zones={[]} />);
    expect(await screen.findByTestId('source-zones-empty')).toBeTruthy();
  });

  it('zones не переданы (undefined) → пустое состояние, без падения', async () => {
    render(<SourceZones />);
    expect(await screen.findByTestId('source-zones-empty')).toBeTruthy();
  });
});
