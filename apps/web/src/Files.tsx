import {
  errorCode,
  type Attachment,
  type ErrorCode,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { IconButton } from '@cyphrnex/ui';
import { useId, useRef, useState } from 'react';
import { usePlatform } from './platform.ts';
import { useFormat } from './useFormat.ts';

/** The files of a record, or of an earlier version. */
export function Files({
  record,
  open,
}: {
  record: RecordSummary;
  open: (file: string) => Promise<Blob>;
}) {
  const { t } = useTranslation();
  const { size } = useFormat();
  const platform = usePlatform();
  const id = useId();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  if (record.attachments.length === 0) return null;

  async function save(file: Attachment) {
    setBusy(file.id);
    setError(null);
    try {
      const content = await open(file.id);
      await platform.save(file.name, content.type, content);
    } catch (cause) {
      setError(errorCode(cause));
    }
    setBusy(null);
  }

  return (
    <section aria-labelledby={id}>
      <h2 id={id}>{t('files.title')}</h2>
      <ul className="files">
        {record.attachments.map((file) => (
          <li key={file.id}>
            <span className="file-name">{file.name}</span>
            <span className="hint">{busy === file.id ? t('common.working') : size(file.size)}</span>
            <IconButton
              icon="download"
              label={t('files.download', { name: file.name })}
              disabled={busy !== null}
              onClick={() => void save(file)}
            />
          </li>
        ))}
      </ul>
      {error && (
        <p className="error" role="alert">
          {t(`error.${error}`)}
        </p>
      )}
    </section>
  );
}

interface Added {
  key: number;
  file: File;
}
let nextKey = 0;
export const newFiles = (files: File[]): Added[] => files.map((file) => ({ key: nextKey++, file }));

/** Chooses which stored files stay and which new ones are uploaded when saving. */
export function FileInput({
  kept,
  added,
  limit,
  onKeep,
  onAdd,
}: {
  kept: Attachment[];
  added: Added[];
  /** In MiB. */
  limit: number;
  onKeep: (kept: Attachment[]) => void;
  onAdd: (added: Added[]) => void;
}) {
  const { t } = useTranslation();
  const { size } = useFormat();
  const fileRef = useRef<HTMLInputElement>(null);
  const [tooLarge, setTooLarge] = useState<string[]>([]);
  if (limit === 0 && kept.length === 0) return null;

  const rows = [
    ...kept.map((file) => ({
      key: file.id,
      name: file.name,
      size: file.size,
      remove: () => {
        onKeep(kept.filter((other) => other !== file));
      },
    })),
    ...added.map(({ key, file }) => ({
      key,
      name: file.name,
      size: file.size,
      remove: () => {
        onAdd(added.filter((other) => other.key !== key));
      },
    })),
  ];

  return (
    <fieldset>
      <legend>{t('files.title')}</legend>
      {rows.length > 0 && (
        <ul className="files">
          {rows.map((row) => (
            <li key={row.key}>
              <span className="file-name">{row.name}</span>
              <span className="hint">{size(row.size)}</span>
              <IconButton
                icon="trash"
                label={t('files.remove', { name: row.name })}
                onClick={row.remove}
              />
            </li>
          ))}
        </ul>
      )}
      {limit > 0 && (
        <>
          <input
            ref={fileRef}
            type="file"
            multiple
            hidden
            aria-label={t('files.add')}
            onChange={(event) => {
              const files = [...(event.target.files ?? [])];
              // The same file can then be chosen again.
              event.target.value = '';
              const fits = (file: File) => file.size <= limit * 1024 * 1024;
              setTooLarge(files.filter((file) => !fits(file)).map(({ name }) => name));
              onAdd([...added, ...newFiles(files.filter(fits))]);
            }}
          />
          <button
            type="button"
            className="secondary"
            onClick={() => {
              fileRef.current?.click();
            }}
          >
            {t('files.add')}
          </button>
          <p className="hint">{t('files.hint', { limit })}</p>
          {tooLarge.length > 0 && (
            <p className="error" role="alert">
              {t('files.tooLarge', { names: tooLarge.join(', '), limit })}
            </p>
          )}
        </>
      )}
    </fieldset>
  );
}
