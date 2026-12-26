import { useState, type ReactNode } from 'react';
import { IconButton } from './IconButton.tsx';

export interface FieldLabels {
  copy: string;
  reveal: string;
  hide: string;
}

interface Props {
  label: string;
  value: string;
  labels: FieldLabels;
  onCopy: (value: string) => void;
}

function FieldRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="field" role="group" aria-label={label}>
      <span className="field-label">{label}</span>
      <div className="field-box">{children}</div>
    </div>
  );
}

export function TextField({ label, value, labels, onCopy }: Props) {
  return (
    <FieldRow label={label}>
      <span className="field-value">{value}</span>
      <IconButton
        icon="copy"
        label={labels.copy}
        onClick={() => {
          onCopy(value);
        }}
      />
    </FieldRow>
  );
}

/** While hidden, the value is absent from the DOM and its length is not disclosed. */
export function ConcealedField({ label, value, labels, onCopy }: Props) {
  const [revealed, setRevealed] = useState(false);
  return (
    <FieldRow label={label}>
      <span className="field-value mono">{revealed ? value : '••••••••••••'}</span>
      <IconButton
        icon={revealed ? 'eyeoff' : 'eye'}
        label={revealed ? labels.hide : labels.reveal}
        onClick={() => {
          setRevealed(!revealed);
        }}
      />
      <IconButton
        icon="copy"
        label={labels.copy}
        onClick={() => {
          onCopy(value);
        }}
      />
    </FieldRow>
  );
}
