import { useAppSelector } from '@/flavours/glitch/store';
import {
  normalizeAccountDomainDisplayMode,
  parseAccountHandle,
} from '@/flavours/glitch/utils/univtown';

export function useParsedAccountHandle(
  acct: string | undefined,
  localDomain?: string,
) {
  const mode = useAppSelector((state) =>
    normalizeAccountDomainDisplayMode(
      state.local_settings.get('account_domain_display'),
    ),
  );
  const byHost = useAppSelector((state) => state.univtown.universities.byHost);

  return acct ? parseAccountHandle(acct, byHost, mode, localDomain) : undefined;
}
