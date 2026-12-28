import { useSyncExternalStore } from 'react';

import { MachineIcon } from '@/components/icon/MachineIcon';
import { Button } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';
import { subscribeRuntimeEndpointChanged } from '@/lib/runtime-switch';

import { findActiveConnection, MOBILE_CONNECTIONS_CHANGED_EVENT } from './mobileConnections';

const subscribeToConnection = (notify: () => void) => {
  const unsubscribe = subscribeRuntimeEndpointChanged(notify);
  window.addEventListener(MOBILE_CONNECTIONS_CHANGED_EVENT, notify);
  return () => {
    unsubscribe();
    window.removeEventListener(MOBILE_CONNECTIONS_CHANGED_EVENT, notify);
  };
};

const activeLabel = () => findActiveConnection()?.label;

export function MobileInstanceButton({ onClick }: { onClick: () => void }) {
  const { t } = useI18n();
  const label = useSyncExternalStore(subscribeToConnection, activeLabel, activeLabel);
  return (
    <Button
      type="button"
      variant="info"
      size="lg"
      className="min-w-0 shrink justify-start"
      onClick={onClick}
      aria-label={t('mobile.menu.instances')}
      style={{ touchAction: 'manipulation' }}
    >
      <MachineIcon nodeId={null} className="size-[18px]" />
      <span className="block min-w-0 truncate">{label ?? t('mobile.menu.instances')}</span>
    </Button>
  );
}
