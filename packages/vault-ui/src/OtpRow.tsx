import type { OpenVault } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { IconButton } from '@cyphrnex/ui';
import type { OtpEntry } from './filter.ts';
import { useNow } from './useNow.ts';

const EXPIRY_WARNING_SECONDS = 5;

/** `123 456` is easier to read and type than `123456`. */
function formatCode(code: string): string {
  const middle = Math.ceil(code.length / 2);
  return `${code.slice(0, middle)} ${code.slice(middle)}`;
}

interface Props {
  vault: OpenVault;
  entry: OtpEntry;
  onCopy: (label: string, code: string) => void;
}

export function OtpRow({ vault, entry, onCopy }: Props) {
  const { t } = useTranslation();
  const { code, remaining } = vault.otpCode(entry.record, entry.index, useNow());
  const expiring = remaining <= EXPIRY_WARNING_SECONDS;
  const label = t('authenticator.codeFor', { name: entry.name });

  return (
    <li className="otp">
      <span className="entry-text">
        <b>{entry.name}</b>
        <span>{entry.account}</span>
      </span>
      <span className="otp-timer" data-expiring={expiring || undefined}>
        {t(expiring ? 'authenticator.expiring' : 'authenticator.remaining', { seconds: remaining })}
        <progress aria-hidden="true" value={remaining} max={entry.period} />
      </span>
      <span className="otp-code mono" role="group" aria-label={label}>
        {formatCode(code)}
      </span>
      <IconButton
        icon="copy"
        label={t('field.copy', { field: label })}
        onClick={() => {
          // Recomputed so that a code expiring this very second is not copied.
          onCopy(label, vault.otpCode(entry.record, entry.index, Date.now()).code);
        }}
      />
    </li>
  );
}
