/** Bound concurrent owner reads to leave capacity in the service's four-connection pool. */
export async function boundedReadMap<T, U>(
  items: readonly T[],
  read: (item: T) => Promise<U>,
): Promise<U[]> {
  const results: U[] = [];
  for (let index = 0; index < items.length; index += 2) {
    const chunk = await Promise.allSettled(items.slice(index, index + 2).map(read));
    for (const result of chunk) {
      if (result.status === 'rejected') throw result.reason;
      results.push(result.value);
    }
  }
  return results;
}
