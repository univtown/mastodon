import type { FC } from 'react';

import classNames from 'classnames';

import { useParsedAccountHandle } from '@/flavours/glitch/hooks/useParsedAccountHandle';

import classes from './styles.module.scss';

export interface AccountHandleProps {
  acct: string;
  localDomain?: string;
  showLeadingAt?: boolean;
  badgeSize?: 'sm' | 'md';
  className?: string;
}

export const AccountHandle: FC<AccountHandleProps> = ({
  acct,
  localDomain,
  showLeadingAt = true,
  badgeSize = 'sm',
  className,
}) => {
  const parsed = useParsedAccountHandle(acct, localDomain);

  if (!parsed) {
    return null;
  }

  const prefix = showLeadingAt ? '@' : '';

  if (!parsed.resolvedDomain) {
    return (
      <>
        {prefix}
        {parsed.username}
      </>
    );
  }

  if (parsed.resolvedDomain.kind === 'domain') {
    return (
      <>
        {prefix}
        {parsed.username}@{parsed.resolvedDomain.domain}
      </>
    );
  }

  const universityName =
    parsed.resolvedDomain.university?.university_name.trim();
  const badgeTitle =
    universityName !== undefined && universityName.length > 0
      ? `${universityName} (${parsed.resolvedDomain.domain})`
      : parsed.resolvedDomain.domain;

  return (
    <span className={classNames(classes.handle, className)}>
      <span className={classes.username}>
        {prefix}
        {parsed.username}
      </span>
      <span className='sr-only'> </span>
      <span
        className={classNames(classes.badge, classes[badgeSize])}
        title={badgeTitle}
      >
        <span className={classes.badgeLabel}>
          {parsed.resolvedDomain.label}
        </span>
      </span>
    </span>
  );
};
