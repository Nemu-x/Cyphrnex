import { useTranslation } from '@cyphrnex/i18n';
import type { ReactNode } from 'react';

interface Props {
  text: string;
  /** Label of the button that carries it out. */
  label: string;
  onConfirm: () => void;
  onCancel: () => void;
  children?: ReactNode;
}

/** Asks before something that is hard to undo. */
export function Question({ text, label, onConfirm, onCancel, children }: Props) {
  const { t } = useTranslation();
  return (
    <div className="confirm" role="group" aria-label={label}>
      <p>{text}</p>
      {children}
      <button type="button" className="danger" onClick={onConfirm}>
        {label}
      </button>
      <button type="button" className="secondary" autoFocus onClick={onCancel}>
        {t('common.cancel')}
      </button>
    </div>
  );
}
