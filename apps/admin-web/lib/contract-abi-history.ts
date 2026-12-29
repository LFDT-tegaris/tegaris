import { contractOriginal, type ContractOriginal } from './contract-custody';

/** Keep the sealed ABI original without duplicating a large token in localStorage. */
export async function retainAbiOriginal(original: ContractOriginal) {
  if (original.kind !== 'contract-abi') throw Error('Unexpected original');
  const normalized = contractOriginal.parse(original);
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open('openpc-contract-abi-history-v1', 1);
    let blocked = false;
    request.onupgradeneeded = () =>
      request.result.createObjectStore('originals', { keyPath: 'requestKey' });
    request.onsuccess = () => {
      if (blocked) request.result.close();
      else resolve(request.result);
    };
    request.onerror = () => reject(request.error);
    request.onblocked = () => {
      blocked = true;
      reject(Error('ABI history is blocked'));
    };
  });
  try {
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction('originals', 'readwrite');
      const store = transaction.objectStore('originals');
      const read = store.get(normalized.requestKey);
      read.onsuccess = () => {
        if (read.result !== undefined) {
          const existing = contractOriginal.safeParse(read.result);
          if (!existing.success || JSON.stringify(existing.data) !== JSON.stringify(normalized))
            transaction.abort();
        } else store.add(normalized);
      };
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error ?? Error('ABI history changed'));
    });
    const retained = await new Promise<unknown>((resolve, reject) => {
      const transaction = db.transaction('originals', 'readonly');
      const read = transaction.objectStore('originals').get(normalized.requestKey);
      read.onsuccess = () => resolve(read.result);
      read.onerror = () => reject(read.error);
    });
    const parsed = contractOriginal.parse(retained);
    if (JSON.stringify(parsed) !== JSON.stringify(normalized))
      throw Error('ABI history not retained');
  } finally {
    db.close();
  }
}
