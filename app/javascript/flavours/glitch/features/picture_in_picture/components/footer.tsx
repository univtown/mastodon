import { useCallback, useMemo } from 'react';

import { defineMessages, useIntl } from 'react-intl';

import { useHistory } from 'react-router-dom';

import { replyComposeById } from '@/flavours/glitch/actions/compose_typed';
import { AnimatedNumber } from '@/flavours/glitch/components/animated_number';
import { StatusReblogButton } from '@/flavours/glitch/components/status/action_bar';
import { useStatusIcons } from '@/flavours/glitch/components/status/hooks';
import OpenInNewIcon from '@/material-icons/400-24px/open_in_new.svg?react';
import { openModal } from 'flavours/glitch/actions/modal';
import { IconButton } from 'flavours/glitch/components/icon_button';
import { useIdentity } from 'flavours/glitch/identity_context';
import { showStatsInFeed } from 'flavours/glitch/initial_state';
import type { Account } from 'flavours/glitch/models/account';
import type { Status } from 'flavours/glitch/models/status';
import { makeGetStatus } from 'flavours/glitch/selectors';
import type { RootState } from 'flavours/glitch/store';
import { useAppSelector, useAppDispatch } from 'flavours/glitch/store';

const messages = defineMessages({
  reply: { id: 'status.reply', defaultMessage: 'Reply' },
  replyAll: { id: 'status.replyAll', defaultMessage: 'Reply to thread' },
  open: { id: 'status.open', defaultMessage: 'Expand this status' },
});

type GetStatusSelector = (
  state: RootState,
  props: { id?: string | null; contextType?: string },
) => Status | null;

export const Footer: React.FC<{
  statusId: string;
  withOpenButton?: boolean;
  onClose: (arg0?: boolean) => void;
}> = ({ statusId, withOpenButton, onClose }) => {
  const { signedIn } = useIdentity();
  const intl = useIntl();
  const history = useHistory();
  const dispatch = useAppDispatch();
  const getStatus = useMemo(
    () => makeGetStatus() as unknown,
    [],
  ) as GetStatusSelector;
  const status = useAppSelector((state) => getStatus(state, { id: statusId }));
  const account = status?.get('account') as Account | undefined;
  const showReplyCount = useAppSelector(
    (state) =>
      state.local_settings.get('show_status_reply_count', true) as boolean,
  );

  const handleReplyClick = useCallback(() => {
    if (!status) {
      return;
    }

    if (signedIn) {
      onClose(true);

      dispatch(replyComposeById({ statusId: status.get('id') as string }));
    } else {
      dispatch(
        openModal({
          modalType: 'INTERACTION',
          modalProps: {
            intent: 'reply',
            accountId: status.getIn(['account', 'id']),
            url: status.get('uri'),
          },
        }),
      );
    }
  }, [status, signedIn, onClose, dispatch]);

  const handleOpenClick = useCallback(
    (e: React.MouseEvent) => {
      if (e.button !== 0 || !status) {
        return;
      }

      onClose();

      history.push(`/@${account?.acct}/${status.get('id') as string}`);
    },
    [history, status, account, onClose],
  );

  const { reply, like, boost } = useStatusIcons(statusId);

  if (!status) {
    return null;
  }

  const showCounters = showStatsInFeed ?? true;
  const showReplyCountLabel = showCounters && showReplyCount;
  const propagationCount =
    ((status.get('reblogs_count') as number | undefined) ?? 0) +
    ((status.get('quotes_count') as number | undefined) ?? 0);
  const countTitle = (title: string, count: number) =>
    showCounters ? `${title} · ${intl.formatNumber(count)}` : title;

  return (
    <div className='picture-in-picture__footer'>
      <IconButton
        className='status__action-bar-button'
        title={
          showReplyCountLabel
            ? `${reply.title} · ${intl.formatNumber(reply.counter ?? 0)}`
            : reply.title
        }
        active={reply.active}
        icon='reply'
        iconComponent={reply.icon}
        onClick={handleReplyClick}
        counter={
          showReplyCountLabel && (reply.counter ?? 0) > 0
            ? reply.counter
            : undefined
        }
      />

      <StatusReblogButton
        statusId={statusId}
        title={countTitle(boost.title, propagationCount)}
      >
        {showCounters && propagationCount > 0 && (
          <AnimatedNumber value={propagationCount} />
        )}
      </StatusReblogButton>

      <IconButton
        className='status__action-bar-button star-icon'
        animate
        active={like.active}
        title={countTitle(like.title, like.counter ?? 0)}
        icon='star'
        iconComponent={like.icon}
        onClick={like.action}
        counter={
          showCounters && (like.counter ?? 0) > 0 ? like.counter : undefined
        }
      />

      {withOpenButton && (
        <IconButton
          className='status__action-bar-button'
          title={intl.formatMessage(messages.open)}
          icon='external-link'
          iconComponent={OpenInNewIcon}
          onClick={handleOpenClick}
          href={status.get('url') as string}
        />
      )}
    </div>
  );
};
