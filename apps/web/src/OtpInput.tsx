import { errorCode, readOtpImage, type ErrorCode } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput } from '@cyphrnex/vault-ui';
import { useEffect, useEffectEvent, useRef, useState } from 'react';

interface Props {
  value: string;
  onChange: (value: string) => void;
}

/** Accepts a key, a link, or a picture of a QR code: chosen, pasted or dropped. */
export function OtpInput({ value, onChange }: Props) {
  const { t } = useTranslation();
  const fileRef = useRef<HTMLInputElement>(null);
  const [status, setStatus] = useState<'reading' | 'done' | ErrorCode | null>(null);

  async function read(image: File) {
    setStatus('reading');
    try {
      onChange(await readOtpImage(image));
      setStatus('done');
    } catch (cause) {
      setStatus(errorCode(cause));
    }
  }

  const onTransfer = useEffectEvent((event: Event, data: DataTransfer | null) => {
    const image = [...(data?.files ?? [])].find((file) => file.type.startsWith('image/'));
    if (!image) return;
    event.preventDefault();
    void read(image);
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
            if (image)
              void read(image).finally(() => fileRef.current && (fileRef.current.value = ''));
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
        <p className={failed ? 'error' : 'message'} role={failed ? 'alert' : 'status'}>
          {status === 'reading' && t('common.working')}
          {status === 'done' && t('editor.qrDone')}
          {failed && t(`error.${status}`)}
        </p>
      </div>
    </>
  );
}
