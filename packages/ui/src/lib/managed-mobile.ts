import type { ManagedRuntime } from './managed-runtime';

let active: ManagedRuntime | undefined;
export const managedRuntime = () => active;

export const setManagedRuntime = (next?: ManagedRuntime) => {
  if (active === next) return;
  const previous = active;
  active = next;
  previous?.close();
};
