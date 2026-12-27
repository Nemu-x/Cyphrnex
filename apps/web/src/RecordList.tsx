import type { CollectionSummary, RecordSummary } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { Icon, IconButton } from '@cyphrnex/ui';
import {
  recordOrders,
  SearchField,
  splitQuery,
  subtitleOf,
  templates,
  toggleTerm,
  treeOf,
  type RecordOrder,
} from '@cyphrnex/vault-ui';
import { useId, useState, type KeyboardEvent, type ReactNode, type RefObject } from 'react';

/** Terms of the search that people can also choose without knowing them. */
const filters = {
  'has:code': 'withCode',
  '-has:code': 'withoutCode',
  'has:file': 'withFile',
  'has:notes': 'withNotes',
  'older:365': 'old',
} as const;
const filterTerms = Object.keys(filters) as (keyof typeof filters)[];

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
  order: RecordOrder;
  onOrderChange: (order: RecordOrder) => void;
  /** Records chosen for a change of several at once, or null outside of that mode. */
  picked: string[] | null;
  onPick: (picked: string[] | null) => void;
  /** What can be done with them. */
  bulk: ReactNode;
  isWritable: (record: RecordSummary) => boolean;
}

function moveFocus(event: KeyboardEvent<HTMLUListElement>) {
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (!step) return;
  const entries = [...event.currentTarget.querySelectorAll<HTMLElement>('button, input')];
  const current = entries.findIndex((entry) => entry === document.activeElement);
  entries[current + step]?.focus();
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
  order,
  onOrderChange,
  picked,
  onPick,
  bulk,
  isWritable,
}: Props) {
  const { t } = useTranslation();
  const id = useId();
  const [showsFilter, setShowsFilter] = useState(false);
  const count = records.length;
  const terms = splitQuery(query);
  const writable = records.filter(isWritable).map((record) => record.id);
  const isPicked = (record: string) => picked?.includes(record) ?? false;
  const allPicked = writable.length > 0 && writable.every(isPicked);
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
      <div className="list-modes">
        <button
          type="button"
          className="link"
          aria-expanded={showsFilter}
          onClick={() => {
            setShowsFilter(!showsFilter);
          }}
        >
          {t('search.filter')}
        </button>
        {(picked || writable.length > 0) && (
          <button
            type="button"
            className="link"
            onClick={() => {
              onPick(picked ? null : []);
            }}
          >
            {t(picked ? 'bulk.end' : 'bulk.start')}
          </button>
        )}
      </div>
      {showsFilter && (
        <div className="list-filter" role="group" aria-label={t('search.filter')}>
          <div className="select">
            <label htmlFor={`${id}-order`}>{t('search.order')}</label>
            <select
              id={`${id}-order`}
              value={order}
              onChange={(event) => {
                const next = recordOrders.find((known) => known === event.target.value);
                if (next) onOrderChange(next);
              }}
            >
              {recordOrders.map((known) => (
                <option key={known} value={known}>
                  {t(`search.${known}`)}
                </option>
              ))}
            </select>
          </div>
          {filterTerms.map((term) => (
            <label key={term} className="choice">
              <input
                type="checkbox"
                checked={terms.includes(term)}
                onChange={() => {
                  onQueryChange(toggleTerm(query, term));
                }}
              />
              {t(`search.${filters[term]}`)}
            </label>
          ))}
          <p className="hint">{t('search.hint')}</p>
        </div>
      )}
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
      {picked && (
        <label className="choice">
          <input
            type="checkbox"
            checked={allPicked}
            onChange={() => {
              onPick(allPicked ? [] : writable);
            }}
          />
          {t('bulk.all')}
        </label>
      )}
      {bulk}
      <ul onKeyDown={moveFocus}>
        {records.map((record) => {
          const content = (
            <>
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
            </>
          );
          return (
            <li key={record.id}>
              {picked ? (
                <label className="entry">
                  <input
                    type="checkbox"
                    aria-label={record.title}
                    disabled={!isWritable(record)}
                    checked={isPicked(record.id)}
                    onChange={() => {
                      onPick(
                        isPicked(record.id)
                          ? picked.filter((other) => other !== record.id)
                          : [...picked, record.id],
                      );
                    }}
                  />
                  {content}
                </label>
              ) : (
                <button
                  type="button"
                  className="entry"
                  aria-current={record.id === selectedId ? 'true' : undefined}
                  onClick={() => {
                    onSelect(record.id);
                  }}
                >
                  {content}
                </button>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
