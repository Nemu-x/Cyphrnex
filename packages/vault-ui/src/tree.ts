export interface Branch<T> {
  item: T;
  depth: number;
}

/**
 * Items below their parents, in the given order. Items whose parent is unknown stay
 * visible at the top, even if the server claims that parents form a circle.
 */
export function treeOf<T extends { id: string; parent: string | null }>(items: T[]): Branch<T>[] {
  const known = new Set(items.map((item) => item.id));
  const placed = new Set<string>();
  const branches: Branch<T>[] = [];
  function place(item: T, depth: number) {
    if (placed.has(item.id)) return;
    placed.add(item.id);
    branches.push({ item, depth });
    for (const child of items) if (child.parent === item.id) place(child, depth + 1);
  }
  for (const item of items) if (item.parent === null || !known.has(item.parent)) place(item, 0);
  for (const item of items) place(item, 0);
  return branches;
}
