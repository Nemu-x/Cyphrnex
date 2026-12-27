import {
  errorCode,
  recordKinds,
  type ErrorCode,
  type OpenVault,
  type RecordKind,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { IconButton } from '@cyphrnex/ui';
import {
  generateSecret,
  Generator,
  isMultiline,
  isTemplate,
  isTemplateTag,
  OwnershipHint,
  SecretInput,
  templates,
  useCollectionNames,
  useFieldLabel,
} from '@cyphrnex/vault-ui';
import { useId, useState } from 'react';
import { FileInput, type newFiles } from './Files.tsx';
import { OtpInput } from './OtpInput.tsx';
import { otpName } from './otpName.ts';

interface EditedField {
  key: number;
  name: string;
  concealed: boolean;
  /** Null keeps the stored value at position `keep`. */
  value: string | null;
  keep?: number;
  custom: boolean;
}

interface Props {
  vault: OpenVault;
  /** The record to change, or the kind of a new one. */
  source: RecordSummary | RecordKind;
  /** Where a new record goes unless another collection is chosen. */
  collection?: string | undefined;
  onSaved: (id: string) => void;
  onCancel: () => void;
}

let nextKey = 0;
/** Fields that people choose freely, unlike the token of a service. */
const generated = new Set(['password', 'passphrase']);

function templateFields(kind: RecordKind): EditedField[] {
  return templates[kind].fields.map(({ name, concealed = false }) => ({
    key: nextKey++,
    name,
    concealed,
    value: '',
    custom: false,
  }));
}

function storedFields(record: RecordSummary): EditedField[] {
  const known = templates[record.kind].fields.map((field) => field.name as string);
  return record.fields.map(({ name, concealed, value }, index) => ({
    key: nextKey++,
    name,
    concealed,
    value,
    keep: index,
    custom: !known.includes(name),
  }));
}

function lines(text: string): string[] {
  return text.split('\n');
}

export function Editor({ vault, source, collection: suggested, onSaved, onCancel }: Props) {
  const { t } = useTranslation();
  const fieldLabel = useFieldLabel();
  const id = useId();
  const record = typeof source === 'string' ? null : source;
  // What the form started from. The list may load a newer state while it is open.
  const [revision] = useState(record?.revision);
  const [kind, setKind] = useState(typeof source === 'string' ? source : source.kind);
  // Records of people with a certain tag. Their concealed values are never copied.
  const [ownTemplates] = useState(() =>
    record ? [] : vault.records().filter((known) => known.deletedAt === null && isTemplate(known)),
  );
  const [template, setTemplate] = useState('');
  const writable = vault.collections().filter(({ accepts }) => accepts);
  const collectionNames = useCollectionNames(vault);
  // Never a shared one that nobody asked for: others would read what is saved there.
  const [collection, setCollection] = useState(
    () =>
      (writable.find(({ id }) => id === suggested) ?? writable.find((known) => known.default))
        ?.id ?? '',
  );
  const needsChoice = writable.some(({ organization }) => organization !== null);
  const [title, setTitle] = useState(record?.title ?? '');
  const [urls, setUrls] = useState(record?.urls.join('\n') ?? '');
  const [tags, setTags] = useState(record?.tags.join(', ') ?? '');
  const [favorite, setFavorite] = useState(record?.favorite ?? false);
  const [fields, setFields] = useState(() =>
    record ? storedFields(record) : templateFields(kind),
  );
  const [notes, setNotes] = useState<string | null>(record?.hasNotes ? null : '');
  const [keptOtps, setKeptOtps] = useState(() => record?.otps.map((_, index) => index) ?? []);
  const [keptFiles, setKeptFiles] = useState(record?.attachments ?? []);
  const [addedFiles, setAddedFiles] = useState<ReturnType<typeof newFiles>>([]);
  const [otp, setOtp] = useState('');
  const [otpAccount, setOtpAccount] = useState('');
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);
  /** Key of the field that a password is generated for. */
  const [generating, setGenerating] = useState<number | null>(null);
  const isUri = /^\s*otpauth:/i.test(otp);

  function change(key: number, update: Partial<EditedField>) {
    setFields(fields.map((field) => (field.key === key ? { ...field, ...update } : field)));
  }

  function applyTemplate(chosen: string) {
    const from = ownTemplates.find((known) => known.id === chosen);
    setTemplate(from ? chosen : '');
    if (!from) return;
    setKind(from.kind);
    setUrls(from.urls.join('\n'));
    setTags(from.tags.filter((tag) => !isTemplateTag(tag)).join(', '));
    setFields(
      storedFields(from).map(({ key, name, concealed, value, custom }) => ({
        key,
        name,
        concealed,
        value: value ?? '',
        custom,
      })),
    );
  }

  async function save() {
    setBusy(true);
    setError(null);
    try {
      const draft = {
        id: record?.id ?? null,
        ...(revision === undefined ? {} : { revision }),
        ...(!record && collection ? { collection } : {}),
        kind,
        title,
        urls: lines(urls),
        tags: tags.split(','),
        favorite,
        notes,
        fields: fields
          .filter((field) => field.name.trim())
          .map(({ name, concealed, value, keep }) =>
            value === null
              ? { name, concealed, ...(keep === undefined ? { value: '' } : { keep }) }
              : { name, concealed, value },
          ),
        otps: [
          ...keptOtps.map((keep) => ({ keep })),
          ...(otp.trim() ? [{ secret: otp, account: otpAccount }] : []),
        ],
        keepFiles: keptFiles.map(({ id }) => id),
      };
      const saved = await vault.save(
        draft,
        addedFiles.map(({ file }) => file),
      );
      onSaved(saved);
    } catch (cause) {
      setError(errorCode(cause));
      setBusy(false);
    }
  }

  return (
    <form
      className="form"
      aria-label={t(record ? 'editor.editTitle' : 'editor.newTitle')}
      onSubmit={(event) => {
        event.preventDefault();
        void save();
      }}
    >
      <h1>{t(record ? 'editor.editTitle' : 'editor.newTitle')}</h1>
      {ownTemplates.length > 0 && (
        <div className="form-field">
          <label htmlFor={`${id}-template`}>{t('editor.template')}</label>
          <select
            id={`${id}-template`}
            value={template}
            onChange={(event) => {
              applyTemplate(event.target.value);
            }}
          >
            <option value="">{t('editor.noTemplate')}</option>
            {ownTemplates.map((known) => (
              <option key={known.id} value={known.id}>
                {known.title}
              </option>
            ))}
          </select>
        </div>
      )}
      {!record && (
        <div className="form-field">
          <label htmlFor={`${id}-kind`}>{t('editor.kind')}</label>
          <select
            id={`${id}-kind`}
            value={kind}
            onChange={(event) => {
              const next = recordKinds.find((known) => known === event.target.value);
              if (!next) return;
              setKind(next);
              setTemplate('');
              // Values entered so far stay if the new kind has the same field.
              setFields(
                templateFields(next).map((field) => ({
                  ...field,
                  value: fields.find((old) => old.name === field.name)?.value ?? '',
                })),
              );
            }}
          >
            {recordKinds.map((known) => (
              <option key={known} value={known}>
                {t(`kind.${known}`)}
              </option>
            ))}
          </select>
        </div>
      )}
      {!record && needsChoice && (
        <div className="form-field">
          <label htmlFor={`${id}-collection`}>{t('vault.collection')}</label>
          <select
            id={`${id}-collection`}
            required
            value={collection}
            onChange={(event) => {
              setCollection(event.target.value);
            }}
          >
            {collection === '' && <option value="" />}
            {writable.map((known) => (
              <option key={known.id} value={known.id}>
                {collectionNames.full(known)}
              </option>
            ))}
          </select>
          <OwnershipHint vault={vault} collection={collection} />
        </div>
      )}
      <div className="form-field">
        <label htmlFor={`${id}-title`}>{t('editor.title')}</label>
        <input
          id={`${id}-title`}
          type="text"
          autoComplete="off"
          autoFocus
          required
          value={title}
          onChange={(event) => {
            setTitle(event.target.value);
          }}
        />
      </div>
      {fields.map((field) => (
        <div key={field.key} className="edited-field">
          {field.custom && (
            <div className="form-row">
              <div className="form-field">
                <label htmlFor={`${id}-name-${String(field.key)}`}>{t('editor.fieldName')}</label>
                <input
                  id={`${id}-name-${String(field.key)}`}
                  type="text"
                  autoComplete="off"
                  value={field.name}
                  onChange={(event) => {
                    change(field.key, { name: event.target.value });
                  }}
                />
              </div>
              <IconButton
                icon="trash"
                label={t('editor.removeField', { field: field.name })}
                onClick={() => {
                  setFields(fields.filter(({ key }) => key !== field.key));
                }}
              />
            </div>
          )}
          {field.concealed ? (
            <>
              <SecretInput
                label={fieldLabel(field.name) || t('editor.fieldValue')}
                value={field.value}
                multiline={isMultiline(field.name)}
                autoComplete={field.name === 'password' ? 'new-password' : 'off'}
                onChange={(value) => {
                  change(field.key, { value });
                }}
                reveal={
                  record && field.keep !== undefined
                    ? () => vault.revealField(record.id, field.keep ?? 0)
                    : undefined
                }
                generate={
                  generated.has(field.name)
                    ? () => {
                        setGenerating(null);
                        return generateSecret(vault);
                      }
                    : undefined
                }
              />
              {generated.has(field.name) &&
                (generating === field.key ? (
                  <Generator
                    vault={vault}
                    onUse={(value) => {
                      change(field.key, { value });
                      setGenerating(null);
                    }}
                    onClose={() => {
                      setGenerating(null);
                    }}
                  />
                ) : (
                  <button
                    type="button"
                    className="link generate"
                    onClick={() => {
                      setGenerating(field.key);
                    }}
                  >
                    {t('generator.open')}
                  </button>
                ))}
            </>
          ) : (
            <div className="form-field">
              <label htmlFor={`${id}-value-${String(field.key)}`}>
                {fieldLabel(field.name) || t('editor.fieldValue')}
              </label>
              {isMultiline(field.name) ? (
                <textarea
                  id={`${id}-value-${String(field.key)}`}
                  rows={3}
                  value={field.value ?? ''}
                  onChange={(event) => {
                    change(field.key, { value: event.target.value });
                  }}
                />
              ) : (
                <input
                  id={`${id}-value-${String(field.key)}`}
                  type="text"
                  autoComplete="off"
                  value={field.value ?? ''}
                  onChange={(event) => {
                    change(field.key, { value: event.target.value });
                  }}
                />
              )}
            </div>
          )}
        </div>
      ))}
      {(templates[kind].hasUrls ?? urls !== '') && (
        <div className="form-field">
          <label htmlFor={`${id}-urls`}>{t('editor.urls')}</label>
          <textarea
            id={`${id}-urls`}
            rows={2}
            value={urls}
            onChange={(event) => {
              setUrls(event.target.value);
            }}
          />
        </div>
      )}
      {keptOtps.map((index) => {
        const stored = record?.otps[index];
        const name = stored?.issuer || stored?.account || title;
        return (
          <div key={index} className="kept-otp">
            <span>{t('authenticator.codeFor', { name })}</span>
            <IconButton
              icon="trash"
              label={t('editor.removeOtp', { name })}
              onClick={() => {
                setKeptOtps(keptOtps.filter((kept) => kept !== index));
              }}
            />
          </div>
        );
      })}
      <OtpInput
        value={otp}
        onChange={(next) => {
          setOtp(next);
          if (!title.trim()) setTitle(otpName(next));
        }}
      />
      {otp.trim() !== '' && !isUri && (
        <div className="form-field">
          <label htmlFor={`${id}-otp-account`}>{t('authenticator.account')}</label>
          <input
            id={`${id}-otp-account`}
            type="text"
            autoComplete="off"
            value={otpAccount}
            onChange={(event) => {
              setOtpAccount(event.target.value);
            }}
          />
        </div>
      )}
      <SecretInput
        label={t('field.notes')}
        value={notes}
        onChange={setNotes}
        multiline
        reveal={record ? () => vault.revealNotes(record.id) : undefined}
      />
      <FileInput
        kept={keptFiles}
        added={addedFiles}
        limit={vault.policies.attachmentMib}
        onKeep={setKeptFiles}
        onAdd={setAddedFiles}
      />
      <div className="form-field">
        <label htmlFor={`${id}-tags`}>{t('editor.tags')}</label>
        <input
          id={`${id}-tags`}
          type="text"
          autoComplete="off"
          value={tags}
          onChange={(event) => {
            setTags(event.target.value);
          }}
        />
        <p className="hint">{t('editor.templateHint')}</p>
      </div>
      <label className="choice">
        <input
          type="checkbox"
          checked={favorite}
          onChange={(event) => {
            setFavorite(event.target.checked);
          }}
        />
        {t('vault.favorite')}
      </label>
      <div className="form-actions">
        {[false, true].map((concealed) => (
          <button
            key={String(concealed)}
            type="button"
            className="secondary"
            onClick={() => {
              setFields([
                ...fields,
                { key: nextKey++, name: '', concealed, value: '', custom: true },
              ]);
            }}
          >
            {t(concealed ? 'editor.addConcealed' : 'editor.addText')}
          </button>
        ))}
      </div>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      <div className="form-actions">
        <button type="submit" className="primary" disabled={busy}>
          {t(busy ? 'common.saving' : 'common.save')}
        </button>
        <button type="button" className="secondary" onClick={onCancel}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}
