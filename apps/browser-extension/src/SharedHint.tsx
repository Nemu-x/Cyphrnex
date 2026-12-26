import type { OpenVault } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCollectionNames } from '@cyphrnex/vault-ui';

interface Props {
  vault: OpenVault;
  collection: string;
}

/** Says who else reads what is about to be saved, if it does not stay personal. */
export function SharedHint({ vault, collection }: Props) {
  const { t } = useTranslation();
  const { full } = useCollectionNames(vault);
  const target = vault.collections().find(({ id }) => id === collection);
  if (!target || target.organization === null) return null;
  return <p className="hint">{t('extension.sharedTarget', { collection: full(target) })}</p>;
}
