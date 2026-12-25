import 'i18next';

import type { defaultNS, resources } from './resources';

// Makes translation keys type-checked: t('home.title') compiles, typos do not.
declare module 'i18next' {
  interface CustomTypeOptions {
    defaultNS: typeof defaultNS;
    resources: (typeof resources)['en'];
  }
}
