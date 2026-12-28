import {
  errorCode,
  type DirectoryGroup,
  type ErrorCode,
  type GroupLinks,
  type Organization,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useId, useState } from 'react';

/** Long enough that typing a word asks once. */
const PAUSE = 300;

/** Whether somebody typed or chose a distinguished name instead of a part of a name. */
const isComplete = (text: string) => text.includes('=');

/** Names a group of a provider. Those of a directory are found while typing. */
export function ExternalGroup({
  server,
  provider,
  value,
  onChange,
}: {
  server: Organization;
  provider: GroupLinks['providers'][number];
  value: string;
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const { directory } = provider;
  const text = value.trim();
  const isSearch = directory && text.length >= 2 && !isComplete(text);
  const [answer, setAnswer] = useState<{
    text: string;
    provider: string;
    groups: DirectoryGroup[];
    error: ErrorCode | null;
  } | null>(null);

  useEffect(() => {
    if (!isSearch) return undefined;
    let current = true;
    const timer = setTimeout(() => {
      const found = (groups: DirectoryGroup[], error: ErrorCode | null) => {
        if (current) setAnswer({ text, provider: provider.id, groups, error });
      };
      server.searchGroups(provider.id, text).then(
        (groups) => {
          found(groups, null);
        },
        (cause: unknown) => {
          found([], errorCode(cause));
        },
      );
    }, PAUSE);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [server, provider.id, text, isSearch]);

  // The answer to an earlier text says nothing about this one.
  const shown =
    isSearch && answer?.text === text && answer.provider === provider.id ? answer : null;

  return (
    <div className="form-field">
      <label htmlFor={id}>
        {t(directory ? 'organization.linkDirectoryGroup' : 'organization.linkClaimGroup')}
      </label>
      <input
        id={id}
        type="text"
        autoComplete="off"
        spellCheck={false}
        required
        maxLength={500}
        aria-describedby={`${id}-hint`}
        value={value}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      />
      <div role="status">
        {shown && (shown.error ?? shown.groups.length === 0) && (
          <p className={shown.error ? 'error' : 'hint'}>
            {t(shown.error ? `error.${shown.error}` : 'organization.noGroupFound')}
          </p>
        )}
      </div>
      {shown && shown.groups.length > 0 && (
        <ul className="found" aria-label={t('organization.groupsFound')}>
          {shown.groups.map((group) => (
            <li key={group.name}>
              <button
                type="button"
                onClick={() => {
                  onChange(group.name);
                }}
              >
                <b>{group.title}</b>
                <span>{group.name}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      <p id={`${id}-hint`} className="hint">
        {t(directory ? 'organization.linkDirectoryHint' : 'organization.linkClaimHint')}
      </p>
    </div>
  );
}
