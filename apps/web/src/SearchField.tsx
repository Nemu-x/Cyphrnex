import { Icon } from '@cyphrnex/ui';
import type { RefObject } from 'react';

interface Props {
  label: string;
  value: string;
  inputRef: RefObject<HTMLInputElement | null>;
  onChange: (value: string) => void;
}

export function SearchField({ label, value, inputRef, onChange }: Props) {
  return (
    <label className="search">
      <Icon name="search" />
      <input
        ref={inputRef}
        type="search"
        aria-label={label}
        placeholder={label}
        autoComplete="off"
        spellCheck={false}
        value={value}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      />
      <kbd>Ctrl K</kbd>
    </label>
  );
}
