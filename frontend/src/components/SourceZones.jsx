// Блок «Источники активности» в карточке инцидента (правка заказчика №3).
// По каждому distinct src_ip событий — зона из справочника network_zones:
// internal — внутрикорпоративная подсеть с её назначением (скрапер/сканер),
// external (в т.ч. «не найден в справочнике») — внешний источник, «по умолчанию
// недоверенный». Аналитик видит принадлежность источника рядом с оценкой
// критичности. Данные — IncidentDetailOut.source_zones (резолв на лету на бэкенде).

import React from 'react';

export default function SourceZones({ zones }) {
  const items = Array.isArray(zones) ? zones : [];
  return (
    <section className="source-zones" data-testid="source-zones">
      <label>Источники активности</label>
      {items.length === 0 ? (
        <div className="sz-empty" data-testid="source-zones-empty">
          События инцидента не содержат IP-источников.
        </div>
      ) : (
        <div className="sz-body">
          {items.map(z => (
            <div key={z.src_ip} className="sz-line" data-testid="source-zone-item">
              <span
                className={`sz-badge sz-${z.zone_type === 'internal' ? 'internal' : 'external'}`}
                title="Зона из справочника подсетей (network_zones): внутрикорпоративная — разрешённая активность владельца зоны; внешняя/не найденная — недоверенный источник"
              >
                {z.zone_type === 'internal' ? 'внутрикорпоративный' : 'внешний'}
              </span>
              <b>{z.src_ip}</b>
              <span className="sz-zone">
                {z.zone_name
                  ? ` — ${z.zone_name}${z.cidr ? ` (${z.cidr})` : ''}`
                  : ' — не найден в справочнике подсетей'}
              </span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
