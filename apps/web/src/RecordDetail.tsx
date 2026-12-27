import {
  errorCode,
  type ErrorCode,
  type CollectionSummary,
  type OpenVault,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { IconButton } from '@cyphrnex/ui';
import { moveTargets, OwnershipHint, RecordFields, useCollectionNames } from '@cyphrnex/vault-ui';
import { useId, useState } from 'react';
import { Files } from './Files.tsx';
import { History } from './History.tsx';
import { OtpTransfer } from './OtpTransfer.tsx';
import { useFormat } from './useFormat.ts';

interface Props {
  vault: OpenVault;
  record: RecordSummary;
  onBack: () => void;
  onEdit: () => void;
  /** The record has new content. */
  onChanged: () => void;
  /** The record moved to or from the trash, or is gone. */
  onRemoved: () => void;
}

export function RecordDetail({ vault, record, onBack, onEdit, onChanged, onRemoved }: Props) {
  const { t } = useTranslation();
  const { date } = useFormat();
  const [confirming, setConfirming] = useState(false);
  const [showingHistory, setShowingHistory] = useState(false);
  const [error, setError] = useState<ErrorCode | null>(null);
  const { deletedAt } = record;
  const collections = vault.collections();
  const collectionNames = useCollectionNames(vault);
  const collection = collections.find(({ id }) => id === record.collection);
  const canWrite = collection?.writes ?? false;
  const targets = moveTargets(vault, [record.collection]);

  async function run(action: () => Promise<void>) {
    try {
      await action();
      onRemoved();
    } catch (cause) {
      setError(errorCode(cause));
      setConfirming(false);
    }
  }

  return (
    <>
      <header className="detail-header">
        <IconButton icon="left" label={t('vault.back')} className="back" onClick={onBack} />
        <div className="detail-title">
          <h1>{record.title}</h1>
          <p>
            {[
              t(`kind.${record.kind}`),
              ...(collection?.organization ? [collectionNames.full(collection)] : []),
              ...record.tags,
            ].join(' · ')}
          </p>
        </div>
        {deletedAt === null && canWrite && (
          <>
            {collection?.accepts && (
              <IconButton icon="edit" label={t('vault.edit')} onClick={onEdit} />
            )}
            <IconButton
              icon="trash"
              label={t('vault.delete')}
              onClick={() => void run(() => vault.remove(record.id))}
            />
          </>
        )}
      </header>
      {deletedAt !== null && (
        <div className="confirm" role="group" aria-label={t('nav.trash')}>
          <p>
            {confirming
              ? t('vault.eraseQuestion')
              : t('vault.inTrash', {
                  time: date(deletedAt),
                  count: vault.policies.trashDays,
                })}
          </p>
          {!canWrite ? null : confirming ? (
            <>
              <button
                type="button"
                className="danger"
                onClick={() => void run(() => vault.erase(record.id))}
              >
                {t('vault.eraseConfirm')}
              </button>
              <button
                type="button"
                className="secondary"
                autoFocus
                onClick={() => {
                  setConfirming(false);
                }}
              >
                {t('common.cancel')}
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                className="secondary"
                onClick={() => void run(() => vault.restore(record.id))}
              >
                {t('vault.restore')}
              </button>
              {/* A trustee with limited time leaves that to the successor. */}
              {collection?.recoveredUntil === null && (
                <button
                  type="button"
                  className="danger"
                  onClick={() => {
                    setConfirming(true);
                  }}
                >
                  {t('vault.erase')}
                </button>
              )}
            </>
          )}
        </div>
      )}
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {!canWrite && <p className="hint">{t('vault.readOnly')}</p>}
      <RecordFields vault={vault} record={record} />
      <Files record={record} open={(file) => vault.openFile(record.id, file)} />
      {vault.organizations().length > 0 && (
        <OwnershipHint vault={vault} collection={record.collection} />
      )}
      <p className="hint">{t('vault.changed', { time: date(record.updatedAt) })}</p>
      {deletedAt === null &&
        (showingHistory ? (
          <History
            vault={vault}
            record={record}
            onRestored={() => {
              setShowingHistory(false);
              onChanged();
            }}
          />
        ) : (
          <button
            type="button"
            className="link"
            onClick={() => {
              setShowingHistory(true);
            }}
          >
            {t('history.show')}
          </button>
        ))}
      {deletedAt === null && record.otps.length > 0 && (
        <OtpTransfer vault={vault} record={record} />
      )}
      {deletedAt === null && canWrite && targets.length > 0 && (
        <Move
          targets={targets}
          nameOf={collectionNames.full}
          onMove={(target) => run(() => vault.move(record.id, target))}
        />
      )}
    </>
  );
}

function Move({
  targets,
  nameOf,
  onMove,
}: {
  targets: CollectionSummary[];
  nameOf: (collection: CollectionSummary) => string;
  onMove: (target: string) => Promise<void>;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [open, setOpen] = useState(false);
  const [target, setTarget] = useState('');
  const [busy, setBusy] = useState(false);

  if (!open) {
    return (
      <button
        type="button"
        className="link block"
        onClick={() => {
          setOpen(true);
        }}
      >
        {t('vault.move')}
      </button>
    );
  }
  return (
    <form
      className="form"
      aria-label={t('vault.move')}
      onSubmit={(event) => {
        event.preventDefault();
        setBusy(true);
        void onMove(target).finally(() => {
          setBusy(false);
        });
      }}
    >
      <p className="hint">{t('vault.moveHint')}</p>
      <div className="form-field">
        <label htmlFor={id}>{t('vault.move')}</label>
        <select
          id={id}
          required
          value={target}
          onChange={(event) => {
            setTarget(event.target.value);
          }}
        >
          <option value="" />
          {targets.map((collection) => (
            <option key={collection.id} value={collection.id}>
              {nameOf(collection)}
            </option>
          ))}
        </select>
      </div>
      <div className="form-actions">
        <button type="submit" className="primary" disabled={busy}>
          {t('vault.moveSubmit')}
        </button>
        <button
          type="button"
          className="secondary"
          onClick={() => {
            setOpen(false);
          }}
        >
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}
