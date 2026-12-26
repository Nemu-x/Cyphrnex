import { errorCode, readOtpImage, splitOtpCodes, type ErrorCode } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput } from '@cyphrnex/vault-ui';
import { useEffect, useEffectEvent, useId, useRef, useState } from 'react';
import { Camera } from './Camera.tsx';
import { otpLabel } from './otpName.ts';

interface Props {
  value: string;
  onChange: (value: string) => void;
}

/** Accepts a key, a link, or a picture of a QR code: chosen, pasted or dropped. */
export function OtpInput({ value, onChange }: Props) {
  const { t } = useTranslation();
  const fileRef = useRef<HTMLInputElement>(null);
  const id = useId();
  const [status, setStatus] = useState<'reading' | 'done' | ErrorCode | null>(null);
  const [scanning, setScanning] = useState(false);
  /** The links of a picture with several authenticators. */
  const [links, setLinks] = useState<string[]>([]);
  const [unusable, setUnusable] = useState(0);

  async function use(read: () => Promise<string[]>) {
    setStatus('reading');
    setLinks([]);
    try {
      const found = await splitOtpCodes(await read());
      if (found.links.length + found.unusable > 1) {
        // One record rarely belongs to all of them. The wanted one may be unusable.
        setLinks(found.links);
        setUnusable(found.unusable);
        setStatus(null);
        return;
      }
      onChange(found.links[0] ?? '');
      setStatus('done');
    } catch (cause) {
      setStatus(errorCode(cause));
    }
  }

  const onTransfer = useEffectEvent((event: Event, data: DataTransfer | null) => {
    const image = [...(data?.files ?? [])].find((file) => file.type.startsWith('image/'));
    if (!image) return;
    event.preventDefault();
    void use(() => readOtpImage(image));
  });

  // Anywhere on the page, so that nobody has to focus the right input first.
  useEffect(() => {
    const onPaste = (event: ClipboardEvent) => {
      onTransfer(event, event.clipboardData);
    };
    const onDrop = (event: DragEvent) => {
      onTransfer(event, event.dataTransfer);
    };
    const onDragOver = (event: DragEvent) => {
      // Without this, the browser would open the picture instead.
      if (event.dataTransfer?.types.includes('Files')) event.preventDefault();
    };
    document.addEventListener('paste', onPaste);
    document.addEventListener('drop', onDrop);
    document.addEventListener('dragover', onDragOver);
    return () => {
      document.removeEventListener('paste', onPaste);
      document.removeEventListener('drop', onDrop);
      document.removeEventListener('dragover', onDragOver);
    };
  }, []);

  const failed = status !== null && status !== 'reading' && status !== 'done';
  return (
    <>
      <SecretInput
        label={t('authenticator.secret')}
        value={value}
        onChange={(next) => {
          setStatus(null);
          onChange(next);
        }}
        hint={t('editor.otpHint')}
      />
      <div className="qr-import">
        <input
          ref={fileRef}
          type="file"
          accept="image/*"
          hidden
          aria-label={t('editor.chooseQr')}
          onChange={(event) => {
            const [image] = event.target.files ?? [];
            // The same picture can then be chosen again.
            event.target.value = '';
            if (image) void use(() => readOtpImage(image));
          }}
        />
        <button
          type="button"
          className="secondary"
          disabled={status === 'reading'}
          onClick={() => fileRef.current?.click()}
        >
          {t('editor.chooseQr')}
        </button>
        <button
          type="button"
          className="secondary"
          onClick={() => {
            setStatus(null);
            setScanning(!scanning);
          }}
        >
          {t(scanning ? 'camera.stop' : 'camera.start')}
        </button>
        <p className={failed ? 'error' : 'message'} role={failed ? 'alert' : 'status'}>
          {status === 'reading' && t('common.working')}
          {status === 'done' && t('editor.qrDone')}
          {failed && t(`error.${status}`)}
        </p>
      </div>
      {scanning && (
        <Camera
          onCodes={(texts) => {
            setScanning(false);
            void use(() => Promise.resolve(texts));
          }}
        />
      )}
      {links.length > 0 && (
        <div className="form-field">
          <label htmlFor={id}>{t('editor.severalOtps')}</label>
          <select
            id={id}
            value={links.indexOf(value)}
            onChange={(event) => {
              onChange(links[Number(event.target.value)] ?? '');
            }}
          >
            <option value={-1} />
            {links.map((link, index) => (
              <option key={link} value={index}>
                {otpLabel(link)}
              </option>
            ))}
          </select>
          <p className="hint">{t('editor.severalOtpsHint')}</p>
          {unusable > 0 && <p className="error">{t('editor.unusableOtps', { count: unusable })}</p>}
        </div>
      )}
    </>
  );
}
