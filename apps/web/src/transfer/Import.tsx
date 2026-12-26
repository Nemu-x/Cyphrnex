import {
  errorCode,
  readOtpImage,
  type ErrorCode,
  type ImportFile,
  type OpenVault,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput } from '@cyphrnex/vault-ui';
import { useEffect, useRef, useState } from 'react';
import { Camera } from '../Camera.tsx';
import { Preview } from './Preview.tsx';

interface Props {
  vault: OpenVault;
  onChanged: () => void;
}

/** Everything is read and encrypted on this device. */
export function Import({ vault, onChanged }: Props) {
  const { t } = useTranslation();
  const fileRef = useRef<HTMLInputElement>(null);
  const [opened, setOpened] = useState<ImportFile | null>(null);
  /** A file that needs its passphrase. */
  const [locked, setLocked] = useState<File | null>(null);
  const [passphrase, setPassphrase] = useState('');
  /** The codes seen by the camera, or null while it is off. */
  const [scanned, setScanned] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ErrorCode | 'oneFile' | null>(null);
  const isShown = useRef(false);

  useEffect(() => {
    isShown.current = true;
    return () => {
      isShown.current = false;
    };
  }, []);

  // The content is erased as soon as nobody needs it.
  useEffect(
    () => () => {
      opened?.close();
    },
    [opened],
  );

  async function run(action: () => Promise<ImportFile>) {
    setBusy(true);
    setError(null);
    try {
      const file = await action();
      if (!isShown.current) {
        // Nobody would close it.
        file.close();
        return;
      }
      setOpened(file);
      setLocked(null);
      setPassphrase('');
    } catch (cause) {
      setError(errorCode(cause));
    }
    setBusy(false);
  }

  async function read(files: File[]) {
    const [file] = files;
    if (!file) return;
    if (files.every(({ type }) => type.startsWith('image/'))) {
      await run(async () => {
        const codes = [];
        for (const image of files) codes.push(...(await readOtpImage(image)));
        return vault.openCodes([...new Set(codes)]);
      });
      return;
    }
    if (files.length > 1) {
      setError('oneFile');
      return;
    }
    await run(async () => {
      try {
        return await vault.openImport(file);
      } catch (cause) {
        if (errorCode(cause) === 'passphraseNeeded') setLocked(file);
        throw cause;
      }
    });
  }

  if (opened) {
    return (
      <Preview
        vault={vault}
        file={opened}
        onChanged={onChanged}
        onClose={() => {
          setOpened(null);
        }}
      />
    );
  }
  return (
    <>
      <p>{t('import.hint')}</p>
      <ul className="formats">
        {(['psono', 'bitwarden', 'keePass', 'csv', 'codes', 'cyphrnex'] as const).map((source) => (
          <li key={source}>
            <span className="entry-text">
              <b>{t(`import.source.${source}`)}</b>
              <span>{t(`import.how.${source}`)}</span>
            </span>
          </li>
        ))}
      </ul>
      {locked ? (
        <form
          className="form"
          onSubmit={(event) => {
            event.preventDefault();
            void run(() => vault.openImport(locked, passphrase));
          }}
        >
          <SecretInput
            label={t('import.passphrase')}
            value={passphrase}
            onChange={setPassphrase}
            required
            autoComplete="off"
            hint={t('import.passphraseHint', { name: locked.name })}
          />
          <div className="form-actions">
            <button type="submit" className="primary" disabled={busy}>
              {t(busy ? 'common.working' : 'import.open')}
            </button>
            <button
              type="button"
              className="secondary"
              onClick={() => {
                setLocked(null);
                setPassphrase('');
                setError(null);
              }}
            >
              {t('common.cancel')}
            </button>
          </div>
        </form>
      ) : (
        <div className="form-actions">
          <input
            ref={fileRef}
            type="file"
            multiple
            hidden
            aria-label={t('import.choose')}
            onChange={(event) => {
              const files = [...(event.target.files ?? [])];
              // The same file can then be chosen again.
              event.target.value = '';
              setScanned(null);
              void read(files);
            }}
          />
          <button
            type="button"
            className="primary"
            disabled={busy}
            onClick={() => fileRef.current?.click()}
          >
            {t(busy ? 'common.working' : 'import.choose')}
          </button>
          <button
            type="button"
            className="secondary"
            disabled={busy}
            onClick={() => {
              setError(null);
              setScanned(scanned ? null : []);
            }}
          >
            {t(scanned ? 'camera.stop' : 'camera.start')}
          </button>
        </div>
      )}
      {scanned && (
        <div className="form">
          <Camera
            onCodes={(texts) => {
              setScanned((known) => known && [...new Set([...known, ...texts])]);
            }}
          />
          <p role="status">{t('import.scanned', { count: scanned.length })}</p>
          <button
            type="button"
            className="primary"
            disabled={scanned.length === 0}
            onClick={() => {
              setScanned(null);
              void run(async () => {
                await Promise.resolve();
                return vault.openCodes(scanned);
              });
            }}
          >
            {t('import.continue')}
          </button>
        </div>
      )}
      <p className="error" role="alert">
        {error &&
          !(locked && error === 'passphraseNeeded') &&
          t(error === 'oneFile' ? 'import.oneFile' : `error.${error}`)}
      </p>
    </>
  );
}
