import {
  roles,
  type AccessReason,
  type OpenVault,
  type OrganizationDetails,
  type OrganizationSummary,
  type Role,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCollectionNames } from '@cyphrnex/vault-ui';

/** Administrators manage only those below them. The server decides in the end. */
export function manageableRoles(own: Role): Role[] {
  return roles.filter(
    (role) => own === 'owner' || roles.indexOf(role) < roles.indexOf('administrator'),
  );
}

/** Names for identifiers. The server knows those of collections only in encrypted form. */
export function useNames(
  vault: OpenVault,
  organization: OrganizationSummary,
  details: OrganizationDetails | null,
) {
  const { t } = useTranslation();
  const { name: nameOf } = useCollectionNames(vault);
  const collections = new Map(vault.collections().map((known) => [known.id, nameOf(known)]));
  const people = new Map(organization.people.map(({ account, email }) => [account, email]));
  const groups = new Map(details?.groups.map(({ id, name }) => [id, name]));
  const short = (id: string) => id.slice(0, 8);
  const person = (id: string) =>
    people.get(id) ?? details?.members.find(({ account }) => account === id)?.email ?? short(id);
  return {
    /** Whose workspace it is says more than its name, which few people can decrypt. */
    collection: (
      id: string,
      workspaceOf = details?.collections.find((known) => known.id === id)?.workspaceOf ?? null,
    ) =>
      workspaceOf !== null && workspaceOf !== vault.account
        ? t('vault.workspaceOf', { name: person(workspaceOf) })
        : (collections.get(id) ?? t('organization.unnamed', { id: short(id) })),
    person,
    group: (id: string) => groups.get(id) ?? short(id),
    rights: ({ reads = true, writes, shares }: Rights) =>
      reads
        ? [
            t('organization.reads'),
            writes && t('organization.writes'),
            shares && t('organization.shares'),
          ]
            .filter(Boolean)
            .join(', ')
        : t('organization.noAccess'),
  };
}

export type Names = ReturnType<typeof useNames>;

interface Rights {
  reads?: boolean;
  writes: boolean;
  shares: boolean;
}

export interface Access {
  id: string;
  writes: boolean;
  shares: boolean;
  reasons: AccessReason[];
}

/** Adds up reasons, by person or by collection. */
export function combine(reasons: AccessReason[], by: 'account' | 'collection'): Access[] {
  const combined = new Map<string, Access>();
  for (const reason of reasons) {
    const id = reason[by];
    const access = combined.get(id) ?? { id, writes: false, shares: false, reasons: [] };
    access.writes ||= reason.writes;
    access.shares ||= reason.shares;
    access.reasons.push(reason);
    combined.set(id, access);
  }
  return [...combined.values()];
}
