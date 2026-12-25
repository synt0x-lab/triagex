import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link, useRouter } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';

import { api, expectOk } from '@/api/client';
import { forgetSession, useSession } from '@/features/auth/session';
import { idpLogoutURL } from '@/features/auth/sso';
import { secondaryButtonClass } from '@/components/styles';

/** Shows the logged-in user with links to the account page and logout. */
export function UserMenu() {
  const { t } = useTranslation();
  const { data: user } = useSession();
  const queryClient = useQueryClient();
  const router = useRouter();

  const logout = useMutation({
    mutationKey: ['auth', 'logout'],
    mutationFn: async () => {
      const result = await api.POST('/auth/logout');
      expectOk(result);
      return result.data?.logout_url;
    },
    // Forget the session locally even if the server call fails (e.g. the session
    // had already expired): the user asked to be logged out. After a single
    // sign-on session the identity provider ends its login too.
    onSettled: async (logoutURL) => {
      forgetSession(queryClient);
      const idp = idpLogoutURL(logoutURL);
      if (idp) {
        globalThis.location.assign(idp);
        return;
      }
      await router.navigate({ to: '/login' });
    },
  });

  if (!user) {
    return null;
  }

  return (
    <div className="flex items-center gap-3 text-sm">
      <Link
        to="/account"
        className="hover:underline"
        activeProps={{ 'aria-current': 'page', className: 'font-medium' }}
      >
        {user.display_name}
      </Link>
      <button
        type="button"
        disabled={logout.isPending}
        onClick={() => {
          logout.mutate();
        }}
        className={secondaryButtonClass}
      >
        {t('auth.logout')}
      </button>
    </div>
  );
}
