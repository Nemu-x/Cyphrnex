import { useState, type ReactNode } from 'react';
import { IconButton } from './IconButton.tsx';

export interface FieldLabels {
  copy: string;
  reveal: string;
  hide: string;
}

interface Props {
  label: string;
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

export function TextField({ label, value, labels, onCopy }: Props & { value: string }) {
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

/** The value is only requested when someone reveals or copies it. */
export function ConcealedField({
  label,
  reveal,
  labels,
  onCopy,
}: Props & { reveal: () => string }) {
  const [value, setValue] = useState<string | null>(null);
  const revealed = value !== null;
  return (
    <FieldRow label={label}>
      <span className="field-value mono">{value ?? '••••••••••••'}</span>
      <IconButton
        icon={revealed ? 'eyeoff' : 'eye'}
        label={revealed ? labels.hide : labels.reveal}
        onClick={() => {
          setValue(revealed ? null : reveal());
        }}
      />
      <IconButton
        icon="copy"
        label={labels.copy}
        onClick={() => {
          onCopy(reveal());
        }}
      />
    </FieldRow>
  );
}
