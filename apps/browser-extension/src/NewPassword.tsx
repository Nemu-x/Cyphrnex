import type { OpenVault } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { generateSecret, Generator, SecretInput } from '@cyphrnex/vault-ui';
import { useState } from 'react';
import { access, type Page } from './page.ts';

interface Props {
  vault: OpenVault;
  /** Where the password may be filled in, if the record belongs there. */
  page: Page | null;
  value: string;
  onChange: (value: string) => void;
}

/** A password to save, with the generator, which can also fill it into the page. */
export function NewPassword({ vault, page, value, onChange }: Props) {
  const { t } = useTranslation();
  const [generating, setGenerating] = useState(false);
  const [result, setResult] = useState<'filledNew' | 'fillNothing' | 'fillFailed' | null>(null);

  async function fillIn(target: Page) {
    const answer = await access(target, { kind: 'fillNew', password: value }).catch(() => null);
    setResult(answer ? (answer.filled > 0 ? 'filledNew' : 'fillNothing') : 'fillFailed');
  }

  return (
    <>
      <SecretInput
        label={t('field.password')}
        value={value}
        required
        autoComplete="new-password"
        generate={() => {
          setGenerating(false);
          return generateSecret(vault);
        }}
        onChange={(next) => {
          setResult(null);
          onChange(next);
        }}
      />
      {generating ? (
        <Generator
          vault={vault}
          onUse={(next) => {
            setResult(null);
            onChange(next);
            setGenerating(false);
          }}
          onClose={() => {
            setGenerating(false);
          }}
        />
      ) : (
        <div className="form-actions">
          <button
            type="button"
            className="secondary"
            onClick={() => {
              setGenerating(true);
            }}
          >
            {t('generator.open')}
          </button>
          {page && value !== '' && (
            <button type="button" className="secondary" onClick={() => void fillIn(page)}>
              {t('extension.fillNew', { site: new URL(page.origin).host })}
            </button>
          )}
        </div>
      )}
      <p className="message" role="status">
        {result && t(`extension.${result}`)}
      </p>
    </>
  );
}
