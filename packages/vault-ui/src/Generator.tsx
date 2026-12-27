import type { OpenVault, PassphraseRules, PasswordRules } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { IconButton } from '@cyphrnex/ui';
import { useId, useState } from 'react';

const passwordRules: PasswordRules = {
  length: 20,
  lowercase: true,
  uppercase: true,
  digits: true,
  symbols: true,
  avoidAmbiguous: false,
};
const passphraseRules: PassphraseRules = {
  words: 5,
  separator: '-',
  capitalize: false,
  number: false,
};
const characterSets = ['lowercase', 'uppercase', 'digits', 'symbols'] as const;
const strengths = ['trivial', 'weak', 'fair', 'good', 'strong'] as const;

/** What the person chose last. Only in memory, until the page closes. */
let lastRules: PasswordRules | PassphraseRules = passwordRules;

/** A new secret by the rules that were used last. */
export function generateSecret(vault: OpenVault) {
  return vault.generate(lastRules);
}

interface Props {
  vault: OpenVault;
  onUse: (value: string) => void;
  onClose: () => void;
}

export function Generator({ vault, onUse, onClose }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const [rules, setRules] = useState(lastRules);
  const [value, setValue] = useState(() => vault.generate(rules));
  const strength = strengths[vault.strength(value)] ?? 'trivial';

  function change(next: PasswordRules | PassphraseRules) {
    // A password without any characters is impossible.
    if ('length' in next && !characterSets.some((set) => next[set])) return;
    setRules(next);
    setValue(vault.generate(next));
  }

  function option(label: string, checked: boolean, apply: (checked: boolean) => void) {
    return (
      <label key={label} className="choice">
        <input
          type="checkbox"
          checked={checked}
          onChange={(event) => {
            apply(event.target.checked);
          }}
        />
        {label}
      </label>
    );
  }

  function amount(label: string, [min, max]: [number, number], current: number, key: string) {
    return (
      <div className="form-field">
        <label htmlFor={`${id}-amount`}>{`${label}: ${String(current)}`}</label>
        <input
          id={`${id}-amount`}
          type="range"
          min={min}
          max={max}
          value={current}
          onChange={(event) => {
            change({ ...rules, [key]: Number(event.target.value) });
          }}
        />
      </div>
    );
  }

  return (
    <div className="generator" role="group" aria-label={t('generator.title')}>
      <div className="field-box">
        <output className="field-value mono">{value}</output>
        <IconButton
          icon="refresh"
          label={t('generator.again')}
          onClick={() => {
            change(rules);
          }}
        />
      </div>
      <p className="hint" data-strength={strength}>
        {t(`generator.${strength}`)}
      </p>
      <div className="generator-kinds">
        {[passwordRules, passphraseRules].map((kind) => {
          const name = 'words' in kind ? 'passphrase' : 'password';
          return (
            <label key={name} className="choice">
              <input
                type="radio"
                name={`${id}-kind`}
                checked={'words' in kind === 'words' in rules}
                onChange={() => {
                  change(kind);
                }}
              />
              {t(`generator.${name}`)}
            </label>
          );
        })}
      </div>
      {'words' in rules ? (
        <>
          {amount(t('generator.words'), [3, 12], rules.words, 'words')}
          <div className="generator-kinds">
            {option(t('generator.capitalize'), rules.capitalize, (capitalize) => {
              change({ ...rules, capitalize });
            })}
            {option(t('generator.number'), rules.number, (number) => {
              change({ ...rules, number });
            })}
          </div>
        </>
      ) : (
        <>
          {amount(t('generator.length'), [8, 64], rules.length, 'length')}
          <div className="generator-kinds">
            {[...characterSets, 'avoidAmbiguous' as const].map((name) =>
              option(t(`generator.${name}`), rules[name], (checked) => {
                change({ ...rules, [name]: checked });
              }),
            )}
          </div>
        </>
      )}
      <div className="form-actions">
        <button
          type="button"
          className="primary"
          onClick={() => {
            lastRules = rules;
            onUse(value);
          }}
        >
          {t('generator.use')}
        </button>
        <button type="button" className="secondary" onClick={onClose}>
          {t('common.cancel')}
        </button>
      </div>
    </div>
  );
}
