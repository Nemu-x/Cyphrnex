import { useTranslation } from '@cyphrnex/i18n';
import { ConcealedField, IconButton, TextField } from '@cyphrnex/ui';
import { useState } from 'react';
import type { DemoRecord } from './demo.ts';

export function RecordDetail({ record, onBack }: { record: DemoRecord; onBack: () => void }) {
  const { t } = useTranslation();
  const [message, setMessage] = useState('');

  async function copy(field: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setMessage(t('field.copied', { field }));
    } catch {
      setMessage(t('field.copyFailed'));
    }
  }

  return (
    <>
      <header className="detail-header">
        <IconButton icon="left" label={t('vault.back')} className="back" onClick={onBack} />
        <div>
          <h1>{record.title}</h1>
          <p>
            {t(`type.${record.type}`)} · {record.collection}
          </p>
        </div>
      </header>
      {record.fields.map(({ name, value, concealed }) => {
        const label = t(`field.${name}`);
        const Component = concealed ? ConcealedField : TextField;
        return (
          <Component
            key={name}
            label={label}
            value={value}
            labels={{
              copy: t('field.copy', { field: label }),
              reveal: t('field.reveal', { field: label }),
              hide: t('field.hide', { field: label }),
            }}
            onCopy={(copied) => {
              void copy(label, copied);
            }}
          />
        );
      })}
      <p className="message" role="status">
        {message}
      </p>
    </>
  );
}
