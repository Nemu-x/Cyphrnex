import { useTranslation } from '@cyphrnex/i18n';
import { Icon, type IconName } from '@cyphrnex/ui';
import type { KeyboardEvent, RefObject } from 'react';
import type { DemoRecord, RecordType } from './demo.ts';

interface Props {
  records: DemoRecord[];
  icons: Record<RecordType, IconName>;
  query: string;
  searchRef: RefObject<HTMLInputElement | null>;
  selectedId: string | undefined;
  onQueryChange: (query: string) => void;
  onSelect: (id: string) => void;
}

function moveFocus(event: KeyboardEvent<HTMLUListElement>) {
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (!step) return;
  const buttons = [...event.currentTarget.querySelectorAll('button')];
  const current = buttons.findIndex((button) => button === document.activeElement);
  buttons[current + step]?.focus();
  event.preventDefault();
}

export function RecordList({
  records,
  icons,
  query,
  searchRef,
  selectedId,
  onQueryChange,
  onSelect,
}: Props) {
  const { t } = useTranslation();
  return (
    <section className="list" aria-label={t('vault.records')}>
      <label className="search">
        <Icon name="search" />
        <input
          ref={searchRef}
          type="search"
          aria-label={t('vault.search')}
          placeholder={t('vault.search')}
          autoComplete="off"
          spellCheck={false}
          value={query}
          onChange={(event) => {
            onQueryChange(event.target.value);
          }}
        />
        <kbd>Ctrl K</kbd>
      </label>
      <p className="count" role="status">
        {records.length > 0 ? t('vault.items', { count: records.length }) : t('vault.empty')}
      </p>
      <ul onKeyDown={moveFocus}>
        {records.map((record) => (
          <li key={record.id}>
            <button
              type="button"
              className="entry"
              aria-current={record.id === selectedId ? 'true' : undefined}
              onClick={() => {
                onSelect(record.id);
              }}
            >
              <span className="tile">
                <Icon name={icons[record.type]} />
              </span>
              <span className="entry-text">
                <b>{record.title}</b>
                <span>{record.subtitle}</span>
              </span>
              {record.favorite && (
                <span className="starred" role="img" aria-label={t('vault.favorite')}>
                  <Icon name="star" />
                </span>
              )}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
