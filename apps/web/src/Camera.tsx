import { errorCode, scanOtpCodes, type ErrorCode } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useEffectEvent, useRef, useState } from 'react';

interface Props {
  /** Called again and again while codes are visible. */
  onCodes: (texts: string[]) => void;
}

/** Shows the picture of the camera and reads codes in it, until it is removed. */
export function Camera({ onCodes }: Props) {
  const { t } = useTranslation();
  const videoRef = useRef<HTMLVideoElement>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const report = useEffectEvent(onCodes);

  useEffect(() => {
    const video = videoRef.current;
    if (!video) return;
    let removed = false;
    let stop: (() => void) | undefined;
    scanOtpCodes(video, (texts) => {
      report(texts);
    }).then(
      (stopScanning) => {
        // The camera may start only after somebody changed their mind.
        if (removed) stopScanning();
        else stop = stopScanning;
      },
      (cause: unknown) => {
        if (!removed) setError(errorCode(cause));
      },
    );
    return () => {
      removed = true;
      stop?.();
    };
  }, []);

  return (
    <>
      <video
        ref={videoRef}
        className="camera"
        aria-label={t('camera.picture')}
        hidden={error !== null}
        muted
        playsInline
      />
      {error ? (
        <p className="error" role="alert">
          {t(`error.${error}`)}
        </p>
      ) : (
        <p className="hint">{t('camera.hint')}</p>
      )}
    </>
  );
}
