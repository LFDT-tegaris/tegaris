let localSignal = false;
export function consumeLocalSignal() {
  if (!localSignal) return false;
  localSignal = false;
  return true;
}
export function notifySessionChange() {
  try {
    if (typeof BroadcastChannel !== 'undefined') {
      const channel = new BroadcastChannel('openpc-session-change');
      localSignal = true;
      channel.postMessage('changed');
      channel.close();
      return;
    }
  } catch {
    localSignal = false;
  }
  try {
    localStorage.setItem('openpc:session-change', `${Date.now()}:${Math.random()}`);
  } catch {
    // Other windows revalidate on focus.
  }
}
