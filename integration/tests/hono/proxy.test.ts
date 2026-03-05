import { expect, test } from '@playwright/test';

import { appConfigs } from '../../presets';
import type { FakeUser } from '../../testUtils';
import { createTestUtils, testAgainstRunningApps } from '../../testUtils';

testAgainstRunningApps({ withEnv: [appConfigs.envs.withEmailCodesProxy] })(
  'frontend API proxy tests for @hono',
  ({ app }) => {
    test.describe.configure({ mode: 'parallel' });

    let fakeUser: FakeUser;

    test.beforeAll(async () => {
      const u = createTestUtils({ app });
      fakeUser = u.services.users.createFakeUser();
      await u.services.users.createBapiUser(fakeUser);
    });

    test.afterAll(async () => {
      await fakeUser.deleteIfExists();
      await app.teardown();
    });

    test('proxies Frontend API requests to /__clerk path', async ({ page, context }) => {
      const u = createTestUtils({ app, page, context });

      // The Express wrapper mounts Hono at /api, so proxy requests go to /api/__clerk/...
      // Hono sees the path without the /api prefix, matching the default /__clerk proxy path.
      const url = new URL('/api/__clerk/v1/environment?__clerk_api_version=2021-02-05', app.serverUrl);
      const res = await u.page.request.get(url.toString());

      expect(res.status()).toBe(200);
      const body = await res.json();
      // The environment endpoint returns a JSON object with auth_config and other fields
      expect(body).toHaveProperty('auth_config');
    });

    test('protected routes still require auth when proxy is enabled', async ({ page, context }) => {
      const u = createTestUtils({ app, page, context });
      await u.page.goToRelative('/');
      await u.po.signIn.waitForMounted();

      const url = new URL('/api/protected', app.serverUrl);
      const res = await u.page.request.get(url.toString());
      expect(res.status()).toBe(401);
      expect(await res.text()).toBe('Unauthorized');
    });

    test('authenticated requests work with proxy enabled', async ({ page, context }) => {
      const u = createTestUtils({ app, page, context });
      await u.page.goToRelative('/');

      await u.po.signIn.waitForMounted();
      await u.po.signIn.setIdentifier(fakeUser.email);
      await u.po.signIn.continue();
      await u.po.signIn.setPassword(fakeUser.password);
      await u.po.signIn.continue();

      await u.po.userButton.waitForMounted();

      const url = new URL('/api/protected', app.serverUrl);
      const res = await u.page.request.get(url.toString());
      expect(res.status()).toBe(200);
      expect(await res.text()).toBe('Protected API response');
    });
  },
);
