import type { RecordSummary } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { Icon, IconButton } from '@cyphrnex/ui';
import type { KeyboardEvent, RefObject } from 'react';
import { subtitleOf } from './filter.ts';
import { templates } from './kinds.ts';
import { SearchField } from './SearchField.tsx';

interface Props {
  records: RecordSummary[];
  /** Whether the vault has no records at all. */
  isNew: boolean;
  query: string;
  searchRef: RefObject<HTMLInputElement | null>;
  selectedId: string | undefined;
  onQueryChange: (query: string) => void;
  onSelect: (id: string) => void;
  onAdd: () => void;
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
  isNew,
  query,
  searchRef,
  selectedId,
  onQueryChange,
  onSelect,
  onAdd,
}: Props) {
  const { t } = useTranslation();
  const count = records.length;
  return (
    <section className="list" aria-label={t('vault.records')}>
      <div className="list-tools">
        <SearchField
          label={t('vault.search')}
          value={query}
          inputRef={searchRef}
          onChange={onQueryChange}
        />
        <IconButton icon="plus" label={t('vault.add')} className="add" onClick={onAdd} />
      </div>
      <p className="count" role="status">
        {count > 0 ? t('vault.items', { count }) : t(isNew ? 'vault.new' : 'vault.empty')}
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
                <Icon name={templates[record.kind].icon} />
              </span>
              <span className="entry-text">
                <b>{record.title}</b>
                <span>{subtitleOf(record)}</span>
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
