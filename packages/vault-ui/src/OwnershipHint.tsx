import type { CollectionSummary, OpenVault } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCollectionNames } from './useCollectionNames.ts';

interface Props {
  vault: OpenVault;
  collection: string;
}

/** Says whom a record belongs to and who else can read it, before it is saved. */
export function OwnershipHint({ vault, collection }: Props) {
  const { t, i18n } = useTranslation();
  const { name } = useCollectionNames(vault);
  const target = vault.collections().find(({ id }) => id === collection);
  if (!target) return null;

  function text(known: CollectionSummary) {
    if (known.organization === null) {
      // Officers of an earlier version may still be able to open the account.
      const isOpen = vault.organizations().some(({ oldAgreement }) => oldAgreement);
      return t(isOpen ? 'vault.ownerPersonalAgreed' : 'vault.ownerPersonal');
    }
    const owner = vault.organizations().find(({ id }) => id === known.organization);
    // Never call something private only because the organization is unknown.
    const organization = owner?.name ?? known.organization.slice(0, 8);
    if (known.recoveredUntil !== null) {
      const format = new Intl.DateTimeFormat(i18n.language, {
        dateStyle: 'medium',
        timeStyle: 'short',
      });
      return t('vault.ownerRecovered', { time: format.format(known.recoveredUntil * 1000) });
    }
    if (known.workspaceOf === null) {
      return t('vault.ownerShared', { organization, collection: name(known) });
    }
    return t(known.recoverable ? 'vault.ownerWorkspace' : 'vault.ownerWorkspaceUncovered', {
      organization,
    });
  }

  return <p className="hint">{text(target)}</p>;
}
