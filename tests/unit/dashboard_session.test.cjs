// Run with node --test tests/unit/dashboard_session.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const { OpenGuardWebSocketClient } = require('../../dashboard/static/js/websocket.js');

const storage = new Map();
global.window = {
    sessionStorage: {
        getItem: key => storage.get(key),
        setItem: (key, value) => storage.set(key, value),
        removeItem: key => storage.delete(key)
    },
    location: { replace: () => assert.fail('unexpected redirect') }
};
require('../../dashboard/static/js/common.js');
global.document = { cookie: '' };
const common = window.OGKCommon;

test('parallel HTTP and WebSocket retries share one refresh, including a late 401', async () => {
    storage.set(common.TOKEN_KEY, 'old');
    let refreshes = 0;
    let finishLate;
    const late = new Promise(resolve => { finishLate = resolve; });
    global.fetch = async (url, options) => {
        if (url === '/api/v1/auth/refresh') {
            refreshes++;
            return Response.json({ access_token: 'new' });
        }
        if (options.headers.Authorization === 'Bearer old') {
            if (url === '/late') await late;
            return new Response(null, { status: 401 });
        }
        assert.equal(options.headers.Authorization, 'Bearer new');
        return Response.json({});
    };
    const ws = new OpenGuardWebSocketClient({ serverUrl: 'wss://test.local' });
    const delayed = common.apiFetch('/late');
    const requests = Array.from({ length: 5 }, () => common.apiFetch('/data'));
    assert.equal(await ws._refreshAuthSession(), 'refreshed');
    assert.ok((await Promise.all(requests)).every(response => response.ok));
    finishLate();
    assert.ok((await delayed).ok);
    assert.equal(refreshes, 1);
});

test('anonymous Block preview stays open and a later refresh can succeed', async () => {
    global.fetch = async () => new Response(null, { status: 401 });
    const response = await common.apiFetch('/me', {}, { redirectOnUnauthorized: false });
    assert.equal(response.status, 401);
    global.fetch = async () => Response.json({ access_token: 'next' });
    assert.ok(await common.refreshSessionToken());
    assert.equal(storage.get(common.TOKEN_KEY), 'next');
});
