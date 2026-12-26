import type { CollectionSummary, RecordSummary } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { Icon, IconButton } from '@cyphrnex/ui';
import { SearchField, subtitleOf, templates, treeOf } from '@cyphrnex/vault-ui';
import type { KeyboardEvent, RefObject } from 'react';

interface Props {
  records: RecordSummary[];
  /** What to say if there are no records. */
  empty: 'empty' | 'emptyTrash' | 'new';
  query: string;
  searchRef: RefObject<HTMLInputElement | null>;
  selectedId: string | undefined;
  onQueryChange: (query: string) => void;
  onSelect: (id: string) => void;
  onAdd: () => void;
  onRefresh: () => void;
  /** Shared collections, to choose from where the sidebar has no room for them. */
  collections: CollectionSummary[];
  nameOf: (collection: CollectionSummary) => string;
  collection: string;
  onCollectionChange: (collection: string) => void;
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
  empty,
  query,
  searchRef,
  selectedId,
  onQueryChange,
  onSelect,
  onAdd,
  onRefresh,
  collections,
  nameOf,
  collection,
  onCollectionChange,
}: Props) {
  const { t } = useTranslation();
  const count = records.length;
  return (
    <section className="list" aria-label={t('vault.records')}>
      <div className="list-tools">
        <SearchField
          shortcut="Ctrl K"
          label={t('vault.search')}
          value={query}
          inputRef={searchRef}
          onChange={onQueryChange}
        />
        <IconButton icon="plus" label={t('vault.add')} className="add" onClick={onAdd} />
        <IconButton icon="refresh" label={t('vault.refresh')} onClick={onRefresh} />
      </div>
      {collections.length > 1 && (
        <select
          className="collection-choice"
          aria-label={t('vault.collection')}
          value={collection}
          onChange={(event) => {
            onCollectionChange(event.target.value);
          }}
        >
          <option value="">{t('vault.allCollections')}</option>
          {treeOf(collections).map(({ item, depth }) => (
            <option key={item.id} value={item.id}>
              {`${'– '.repeat(depth)}${nameOf(item)}`}
            </option>
          ))}
        </select>
      )}
      <p className="count" role="status">
        {count > 0 ? t('vault.items', { count }) : t(`vault.${empty}`)}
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
