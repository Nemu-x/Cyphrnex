import type { ComponentProps } from 'react';
import { Icon, type IconName } from './Icon.tsx';

type Props = Omit<ComponentProps<'button'>, 'aria-label' | 'children' | 'title' | 'type'> & {
  icon: IconName;
  label: string;
};

export function IconButton({ icon, label, className = '', ...rest }: Props) {
  return (
    <button
      {...rest}
      type="button"
      className={`icon-button ${className}`}
      aria-label={label}
      title={label}
    >
      <Icon name={icon} />
    </button>
  );
}
