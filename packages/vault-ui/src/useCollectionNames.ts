import type { CollectionSummary, OpenVault } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';

/** Names for display, also if somebody stored one that cannot be decrypted. */
export function useCollectionNames(vault: OpenVault) {
  const { t } = useTranslation();
  const name = (collection: CollectionSummary) =>
    collection.name || t('vault.nameless', { id: collection.id.slice(0, 8) });
  /** With the organization, wherever a choice decides who can read something. */
  const full = (collection: CollectionSummary) => {
    const owner = vault.organizations().find(({ id }) => id === collection.organization);
    return owner ? `${owner.name} / ${name(collection)}` : name(collection);
  };
  return { name, full };
}
