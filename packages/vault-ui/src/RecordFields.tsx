import type { OpenVault, RecordSummary } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { ConcealedField, TextField } from '@cyphrnex/ui';
import { otpEntries } from './filter.ts';
import { OtpRow } from './OtpRow.tsx';
import { useCopy } from './useCopy.ts';
import { useFieldLabel } from './useFieldLabel.ts';

interface Props {
  vault: OpenVault;
  record: RecordSummary;
  /** Where concealed values come from. Without it, the current state of the record. */
  source?: { revealField: (index: number) => string; revealNotes: () => string };
}

/** Everything a record contains. Concealed values are fetched on request only. */
export function RecordFields({
  vault,
  record,
  source = {
    revealField: (index) => vault.revealField(record.id, index),
    revealNotes: () => vault.revealNotes(record.id),
  },
}: Props) {
  const { t } = useTranslation();
  const fieldLabel = useFieldLabel();
  const { message, copy } = useCopy();

  function labels(field: string) {
    return {
      copy: t('field.copy', { field }),
      reveal: t('field.reveal', { field }),
      hide: t('field.hide', { field }),
    };
  }

  function onCopy(label: string) {
    return (value: string) => {
      void copy(label, value);
    };
  }

  return (
    <>
      {record.otps.length > 0 && (
        <ul className="otp-list">
          {otpEntries([record], '').map((entry) => (
            <OtpRow
              key={entry.index}
              vault={vault}
              entry={entry}
              onCopy={(label, code) => {
                void copy(label, code);
              }}
            />
          ))}
        </ul>
      )}
      {record.fields.map(({ name, value, concealed }, index) => {
        const label = fieldLabel(name);
        const shared = { label, labels: labels(label), onCopy: onCopy(label) };
        return concealed ? (
          <ConcealedField key={index} {...shared} reveal={() => source.revealField(index)} />
        ) : (
          value && <TextField key={index} {...shared} value={value} />
        );
      })}
      {record.urls.map((url) => (
        <TextField
          key={url}
          label={t('field.website')}
          value={url}
          labels={labels(t('field.website'))}
          onCopy={onCopy(t('field.website'))}
        />
      ))}
      {record.hasNotes && (
        <ConcealedField
          label={t('field.notes')}
          labels={labels(t('field.notes'))}
          onCopy={onCopy(t('field.notes'))}
          reveal={() => source.revealNotes()}
        />
      )}
      <p className="message" role="status">
        {message}
      </p>
    </>
  );
}
